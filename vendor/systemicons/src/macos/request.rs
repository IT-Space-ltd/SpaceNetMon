use crate::Error;
use objc::runtime::{Object, YES};
use objc::{class, msg_send, sel, sel_impl};
use std::path::Path;
use std::ptr;
use std::{
    env,
    fs::{self, File},
};
use std::{ffi::CString, io::Read};

type Id = *mut Object;
const NIL: Id = ptr::null_mut();

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct NSSize {
    width: f64,
    height: f64,
}

impl NSSize {
    fn new(width: f64, height: f64) -> Self {
        Self { width, height }
    }
}

#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq)]
enum NSBitmapImageFileType {
    NSBitmapImageFileTypePNG = 4,
}

pub fn get_icon(ext: &str, size: f64) -> Result<Vec<u8>, Error> {
    let filename = get_icon_as_file(ext, size)?;
    let mut f = File::open(&filename)?;
    let metadata = fs::metadata(&filename)?;
    let mut buffer = vec![0; metadata.len() as usize];
    f.read_exact(&mut buffer)?;
    Ok(buffer)
}

pub fn get_icon_as_file(ext: &str, size: f64) -> Result<String, Error> {
    unsafe {
        let source_path = CString::new(ext).unwrap();
        let ns_source_path: Id =
            msg_send![class!(NSString), stringWithUTF8String: source_path.as_ptr()];

        let temp_out_path = format!(
            "{}{}.png",
            env::temp_dir().to_str().unwrap(),
            Path::new(ext).file_name().unwrap().to_str().unwrap()
        );

        let out_path = CString::new(temp_out_path.as_str()).unwrap();
        let ns_out_path: Id = msg_send![class!(NSString), stringWithUTF8String: out_path.as_ptr()];

        let ns_workspace: Id = msg_send![class!(NSWorkspace), sharedWorkspace];
        let ns_image: Id = msg_send![ns_workspace, iconForFile: ns_source_path];
        let _: () = msg_send![ns_image, setSize: NSSize::new(size, size)];

        let cg_ref: Id = msg_send![ns_image, CGImageForProposedRect:NIL context:NIL hints:NIL];
        let ns_bitmap_image_ref: Id = msg_send![class!(NSBitmapImageRep), alloc];
        let image_rep: Id = msg_send![ns_bitmap_image_ref, initWithCGImage: cg_ref];
        let image_dimension: NSSize = msg_send![ns_image, size];
        let _: () = msg_send![image_rep, setSize: image_dimension];

        let png_data: Id = msg_send![image_rep, representationUsingType:NSBitmapImageFileType::NSBitmapImageFileTypePNG properties:NIL];
        let _: () = msg_send![png_data, writeToFile:ns_out_path atomically:YES];
        let _: () = msg_send![image_rep, autorelease];

        Ok(temp_out_path)
    }
}
