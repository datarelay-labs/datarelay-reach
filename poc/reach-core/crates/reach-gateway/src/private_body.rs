use axum::body::Body;
use futures_util::StreamExt;

/// A bounded buffer owned by the credential-handling path.
#[derive(Default)]
pub(crate) struct PrivateBytes(pub Vec<u8>);

impl Drop for PrivateBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

pub(crate) async fn read(body: Body, limit: usize) -> Result<PrivateBytes, ()> {
    let mut input = body.into_data_stream();
    let mut bytes = PrivateBytes(Vec::with_capacity(limit));
    while let Some(chunk) = input.next().await {
        let chunk = chunk.map_err(|_| ())?;
        let fits = chunk.len() <= limit - bytes.0.len();
        if fits {
            bytes.0.extend_from_slice(&chunk);
        }
        if let Ok(mut owned) = chunk.try_into_mut() {
            owned.fill(0);
            std::hint::black_box(&owned);
        }
        if !fits {
            return Err(());
        }
    }
    Ok(bytes)
}
