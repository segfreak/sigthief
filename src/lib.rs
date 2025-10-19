use std::convert::TryInto;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use goblin::pe::PE;

/// Extract WIN_CERTIFICATE (signature) from a PE file.
/// Returns the raw certificate bytes.
pub fn extract_signature<P: AsRef<Path>>(input: P) -> io::Result<Vec<u8>> {
  let mut file = File::open(&input)?;
  let mut buffer = Vec::new();
  file.read_to_end(&mut buffer)?;

  let pe = PE::parse(&buffer).map_err(|e| {
    io::Error::new(
      io::ErrorKind::InvalidData,
      format!("failed to parse PE: {}", e),
    )
  })?;

  let (cert_va, cert_size) = pe
    .header
    .optional_header
    .as_ref()
    .and_then(|opt| {
      opt
        .data_directories
        .get_certificate_table()
        .map(|dd| (dd.virtual_address, dd.size))
    })
    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no certificate table entry"))?;

  if cert_va == 0 || cert_size == 0 {
    return Err(io::Error::new(
      io::ErrorKind::NotFound,
      "no signature found",
    ));
  }

  let offset = cert_va as usize;
  let size = cert_size as usize;

  if offset + size > buffer.len() {
    return Err(io::Error::new(
      io::ErrorKind::InvalidData,
      "certificate data exceeds file size",
    ));
  }

  Ok(buffer[offset..offset + size].to_vec())
}

/// Internal: locate the offset (in bytes) of the certificate table entry
fn get_cert_table_offset<P: AsRef<Path>>(path: P) -> io::Result<u64> {
  let mut file = File::open(&path)?;
  let mut buffer = Vec::new();
  file.read_to_end(&mut buffer)?;

  if buffer.len() < 0x40 {
    return Err(io::Error::new(io::ErrorKind::InvalidData, "file too small"));
  }

  let e_lfanew_bytes: [u8; 4] = buffer[0x3c..0x40].try_into().unwrap();
  let e_lfanew = u32::from_le_bytes(e_lfanew_bytes) as usize;

  if buffer.len() < e_lfanew + 24 {
    return Err(io::Error::new(
      io::ErrorKind::InvalidData,
      "invalid PE header",
    ));
  }

  let optional_header_start = e_lfanew + 4 + 20;
  let magic = u16::from_le_bytes(
    buffer[optional_header_start..optional_header_start + 2]
      .try_into()
      .unwrap(),
  );

  let data_dirs_start = match magic {
    0x10b => optional_header_start + 96,  // PE32
    0x20b => optional_header_start + 112, // PE32+
    _ => {
      return Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "unknown optional header magic",
      ))
    }
  };

  let cert_entry_offset = data_dirs_start + 4 * 8;
  Ok(cert_entry_offset as u64)
}

/// Apply a given signature buffer to a PE file (modifies the file in place)
pub fn apply_signature<P: AsRef<Path>>(target: P, signature: &[u8]) -> io::Result<()> {
  let mut file = OpenOptions::new().read(true).write(true).open(&target)?;

  let mut buffer = Vec::new();
  file.read_to_end(&mut buffer)?;
  PE::parse(&buffer).map_err(|e| {
    io::Error::new(
      io::ErrorKind::InvalidData,
      format!("invalid PE file: {}", e),
    )
  })?;

  let file_size = file.metadata()?.len();

  file.seek(SeekFrom::End(0))?;
  file.write_all(signature)?;
  file.sync_all()?;

  let cert_offset = get_cert_table_offset(&target)?;
  file.seek(SeekFrom::Start(cert_offset))?;
  file.write_all(&(file_size as u32).to_le_bytes())?;
  file.write_all(&(signature.len() as u32).to_le_bytes())?;
  file.sync_all()?;

  Ok(())
}

/// Copy signature directly from one PE file to another
pub fn copy_signature<P: AsRef<Path>>(source: P, target: P) -> io::Result<()> {
  let sig = extract_signature(&source)?;
  apply_signature(&target, &sig)
}

/// Remove the digital signature from a PE file (truncates file)
pub fn remove_signature<P: AsRef<Path>>(input: P) -> io::Result<()> {
  let mut file = OpenOptions::new().read(true).write(true).open(&input)?;

  let mut buffer = Vec::new();
  file.read_to_end(&mut buffer)?;
  let pe = PE::parse(&buffer).map_err(|e| {
    io::Error::new(
      io::ErrorKind::InvalidData,
      format!("failed to parse PE: {}", e),
    )
  })?;

  let (cert_va, _) = pe
    .header
    .optional_header
    .as_ref()
    .and_then(|opt| {
      opt
        .data_directories
        .get_certificate_table()
        .map(|dd| (dd.virtual_address, dd.size))
    })
    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no certificate table entry"))?;

  if cert_va == 0 {
    return Err(io::Error::new(
      io::ErrorKind::NotFound,
      "no signature to remove",
    ));
  }

  let cert_table_offset = get_cert_table_offset(&input)?;
  file.seek(SeekFrom::Start(cert_table_offset))?;
  file.write_all(&[0u8; 8])?;
  file.set_len(cert_va as u64)?;

  Ok(())
}

/// Convenience helper: save signature to .bin file
pub fn save_signature<P: AsRef<Path>>(signature: &[u8], output: P) -> io::Result<()> {
  let mut file = File::create(output)?;
  file.write_all(signature)?;
  Ok(())
}

/// Convenience helper: load signature from .bin file
pub fn load_signature<P: AsRef<Path>>(input: P) -> io::Result<Vec<u8>> {
  let mut file = File::open(input)?;
  let mut buf = Vec::new();
  file.read_to_end(&mut buf)?;
  Ok(buf)
}
