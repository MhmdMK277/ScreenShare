//! DXGI Desktop Duplication capture backend (Windows).
//!
//! One D3D11 device is shared by the backend and every monitor capture it
//! opens. Each [`DxgiMonitorCapture`] owns an `IDXGIOutputDuplication` plus a
//! CPU-readable staging texture it copies acquired frames into.

use screenshare_core::frame::{PixelFormat, RawFrame};
use windows::core::Interface;
use windows::Win32::Foundation::{E_ACCESSDENIED, HMODULE};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC;
use windows::Win32::Graphics::Dxgi::{
    IDXGIAdapter, IDXGIDevice, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource,
    DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_NOT_CURRENTLY_AVAILABLE, DXGI_ERROR_NOT_FOUND,
    DXGI_ERROR_SESSION_DISCONNECTED, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
};

use crate::{
    monitor_desc_from_bounds, timestamp_us, utf16_to_string, CaptureBackend, CaptureError,
    MonitorCapture, MonitorDesc,
};

/// Errors that mean "the desktop is momentarily not capturable" (mode switch,
/// UAC secure desktop, session disconnect) rather than a hard failure.
/// Duplication creation is retried on the next `next_frame` call.
fn is_transient(code: windows::core::HRESULT) -> bool {
    code == DXGI_ERROR_ACCESS_LOST
        || code == DXGI_ERROR_NOT_CURRENTLY_AVAILABLE
        || code == DXGI_ERROR_SESSION_DISCONNECTED
        || code == E_ACCESSDENIED
}

pub(crate) struct DxgiBackend {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
}

impl DxgiBackend {
    pub(crate) fn new() -> Result<Self, CaptureError> {
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        // SAFETY: all out-pointers are valid for the duration of the call and
        // receive owned COM interfaces on success.
        unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )?;
        }
        // D3D11CreateDevice fills both out params on success.
        Ok(Self {
            device: device.expect("D3D11CreateDevice succeeded without a device"),
            context: context.expect("D3D11CreateDevice succeeded without a context"),
        })
    }

    fn adapter(&self) -> Result<IDXGIAdapter, CaptureError> {
        let dxgi_device: IDXGIDevice = self.device.cast()?;
        // SAFETY: dxgi_device is a live interface obtained from our device.
        Ok(unsafe { dxgi_device.GetAdapter() }?)
    }

    /// Output at enumeration index `index` on our adapter, or `None` past the
    /// end. The index doubles as the stable monitor id.
    fn output_at(&self, index: u32) -> Result<Option<(IDXGIOutput1, MonitorDesc)>, CaptureError> {
        let adapter = self.adapter()?;
        // SAFETY: adapter is a live interface; EnumOutputs returns
        // DXGI_ERROR_NOT_FOUND past the last output.
        let output = match unsafe { adapter.EnumOutputs(index) } {
            Ok(output) => output,
            Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        // SAFETY: output is a live interface.
        let desc = unsafe { output.GetDesc() }?;
        if !desc.AttachedToDesktop.as_bool() {
            // Not part of the desktop: DesktopCoordinates are meaningless and
            // the output cannot be duplicated.
            return Ok(Some((output.cast()?, placeholder_desc(index))));
        }
        let r = desc.DesktopCoordinates;
        let monitor = monitor_desc_from_bounds(
            index,
            utf16_to_string(&desc.DeviceName),
            r.left,
            r.top,
            r.right,
            r.bottom,
        );
        Ok(Some((output.cast()?, monitor)))
    }
}

/// Marker desc for outputs not attached to the desktop; filtered out of
/// `monitors()` but keeps enumeration indices (= monitor ids) stable.
fn placeholder_desc(index: u32) -> MonitorDesc {
    monitor_desc_from_bounds(index, String::new(), 0, 0, 0, 0)
}

impl CaptureBackend for DxgiBackend {
    fn monitors(&mut self) -> Result<Vec<MonitorDesc>, CaptureError> {
        let mut monitors = Vec::new();
        let mut index = 0;
        while let Some((_, desc)) = self.output_at(index)? {
            // Placeholder (detached) outputs have no name; skip them but keep
            // counting so ids stay aligned with enumeration indices.
            if !desc.info.name.is_empty() {
                monitors.push(desc);
            }
            index += 1;
        }
        Ok(monitors)
    }

    fn open(&mut self, monitor_id: u32) -> Result<Box<dyn MonitorCapture>, CaptureError> {
        let (output, desc) = self
            .output_at(monitor_id)?
            .ok_or(CaptureError::MonitorNotFound(monitor_id))?;
        if desc.info.name.is_empty() {
            return Err(CaptureError::MonitorNotFound(monitor_id));
        }
        // SAFETY: output and device are live interfaces on the same adapter.
        let duplication = unsafe { output.DuplicateOutput(&self.device) }?;
        Ok(Box::new(DxgiMonitorCapture {
            device: self.device.clone(),
            context: self.context.clone(),
            output,
            duplication: Some(duplication),
            staging: None,
            desc,
        }))
    }
}

/// A CPU-readable staging texture sized to the last acquired frame.
struct Staging {
    texture: ID3D11Texture2D,
    width: u32,
    height: u32,
}

struct DxgiMonitorCapture {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    output: IDXGIOutput1,
    /// `None` after access loss; lazily recreated by `ensure_duplication`.
    duplication: Option<IDXGIOutputDuplication>,
    staging: Option<Staging>,
    desc: MonitorDesc,
}

impl DxgiMonitorCapture {
    fn ensure_duplication(&mut self) -> Result<IDXGIOutputDuplication, CaptureError> {
        if let Some(d) = &self.duplication {
            return Ok(d.clone());
        }
        // SAFETY: output and device are live interfaces on the same adapter.
        let d = unsafe { self.output.DuplicateOutput(&self.device) }?;
        self.duplication = Some(d.clone());
        Ok(d)
    }

    /// (Re)build the staging texture if the desktop size changed.
    fn staging_for(
        &mut self,
        desc: &D3D11_TEXTURE2D_DESC,
    ) -> Result<ID3D11Texture2D, CaptureError> {
        if let Some(s) = &self.staging {
            if s.width == desc.Width && s.height == desc.Height {
                return Ok(s.texture.clone());
            }
        }
        let staging_desc = D3D11_TEXTURE2D_DESC {
            Width: desc.Width,
            Height: desc.Height,
            MipLevels: 1,
            ArraySize: 1,
            Format: desc.Format,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut texture: Option<ID3D11Texture2D> = None;
        // SAFETY: staging_desc and the out-pointer are valid for the call.
        unsafe {
            self.device
                .CreateTexture2D(&staging_desc, None, Some(&mut texture))
        }?;
        let texture = texture.expect("CreateTexture2D succeeded without a texture");
        self.staging = Some(Staging {
            texture: texture.clone(),
            width: desc.Width,
            height: desc.Height,
        });
        Ok(texture)
    }

    /// Copy the acquired desktop texture through the staging texture into a
    /// `RawFrame`. Row pitch is kept as the frame stride (no repacking).
    fn copy_to_frame(&mut self, resource: &IDXGIResource) -> Result<RawFrame, CaptureError> {
        let texture: ID3D11Texture2D = resource.cast()?;
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        // SAFETY: texture is live; GetDesc writes to a valid out struct.
        unsafe { texture.GetDesc(&mut desc) };

        let staging = self.staging_for(&desc)?;
        // SAFETY: both textures live on self.device with identical size and
        // format, as CopyResource requires.
        unsafe { self.context.CopyResource(&staging, &texture) };

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        // SAFETY: staging was created with D3D11_CPU_ACCESS_READ and is not
        // currently mapped.
        unsafe {
            self.context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
        }?;

        let stride = mapped.RowPitch as usize;
        let height = desc.Height as usize;
        let row_bytes = desc.Width as usize * PixelFormat::Bgra8.bytes_per_pixel();
        let mut data = Vec::with_capacity(stride * height);
        if height > 0 {
            // All rows are pitch-spaced; only the visible bytes of the final
            // row are guaranteed mapped, so stop there and pad the tail.
            let readable = stride * (height - 1) + row_bytes;
            // SAFETY: Map succeeded, so pData points to at least
            // `stride * (height - 1) + row_bytes` readable bytes for
            // subresource 0 until Unmap.
            let src = unsafe { std::slice::from_raw_parts(mapped.pData as *const u8, readable) };
            data.extend_from_slice(src);
            data.resize(stride * height, 0);
        }
        // SAFETY: pairs the successful Map above.
        unsafe { self.context.Unmap(&staging, 0) };

        Ok(RawFrame {
            width: desc.Width,
            height: desc.Height,
            format: PixelFormat::Bgra8,
            stride,
            data,
            timestamp_us: timestamp_us(),
        })
    }
}

impl MonitorCapture for DxgiMonitorCapture {
    fn next_frame(&mut self, timeout_ms: u32) -> Result<Option<RawFrame>, CaptureError> {
        let duplication = match self.ensure_duplication() {
            Ok(d) => d,
            // Desktop momentarily uncapturable (UAC prompt, mode switch):
            // report "no frame" and retry on the next call.
            Err(CaptureError::Windows(e)) if is_transient(e.code()) => return Ok(None),
            Err(e) => return Err(e),
        };

        let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;
        // SAFETY: duplication is live and the out-pointers are valid.
        let acquired =
            unsafe { duplication.AcquireNextFrame(timeout_ms, &mut frame_info, &mut resource) };

        if let Err(e) = acquired {
            return match e.code() {
                DXGI_ERROR_WAIT_TIMEOUT => Ok(None),
                DXGI_ERROR_ACCESS_LOST => {
                    // Duplication died. Recreate transparently; the caller
                    // just sees a missed frame. If recreation itself fails
                    // transiently, keep retrying on subsequent calls.
                    self.duplication = None;
                    match self.ensure_duplication() {
                        Ok(_) => Ok(None),
                        Err(CaptureError::Windows(e)) if is_transient(e.code()) => Ok(None),
                        Err(_) => Err(CaptureError::AccessLost),
                    }
                }
                _ => Err(e.into()),
            };
        }

        // LastPresentTime == 0 means only the mouse pointer changed; there is
        // no new desktop image to deliver.
        let result = match &resource {
            Some(res) if frame_info.LastPresentTime != 0 => self.copy_to_frame(res).map(Some),
            _ => Ok(None),
        };

        // SAFETY: pairs the successful AcquireNextFrame above. Must run on
        // every path (including copy errors) or the duplication wedges.
        if let Err(e) = unsafe { duplication.ReleaseFrame() } {
            tracing::warn!(error = %e, "ReleaseFrame failed; recreating duplication");
            self.duplication = None;
        }
        result
    }

    fn desc(&self) -> &MonitorDesc {
        &self.desc
    }
}
