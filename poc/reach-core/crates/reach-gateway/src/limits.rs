//! How large a request may be. One table: what the schema of a tool allows, what the Core takes and what the web server
//! before it lets through are made from it, so that none of them refuses what another one offers.
//! The address service (`reach-edge`) compiles this same file.

/// The most of a file that one `file_put` carries, and one `artifact_fetch` gives.
pub const FILE_CHUNK: usize = 512 * 1024;
/// The same chunk as the text it is sent as (`data_base64`).
pub const FILE_CHUNK_BASE64: usize = FILE_CHUNK.div_ceil(3) * 4;
/// Any other request of an AI client, and what surrounds the chunk in one that carries a file.
pub const CALL: usize = 64 * 1024;
/// A request that carries a chunk of a file.
pub const FILE_CALL: usize = FILE_CHUNK_BASE64 + CALL;
