// A1-3: admission wrapper for per-member Browser Workers. A worker holds its allocator place until its binding is
// confirmed gone: a clean disconnect or a dispose returns it, an unclean disconnect or an incomplete cleanup does not.
export function createWorkerAdmission({allocator, openWorker}) {
  return async function openPublicWorker(config) {
    const admission = allocator.admit(config.member);
    if (!admission.ok) {
      throw Object.assign(Error(`Browser worker capacity reached (${admission.reason}); retry after ${admission.retry_after_seconds} seconds`),
        {code:"WORKER_CAPACITY", reason:admission.reason, retryAfterSeconds:admission.retry_after_seconds});
    }
    try {
      const binding = await openWorker(config);
      return Object.freeze({...binding,
        disconnect:async () => {
          const clean = await binding.disconnect();
          if (clean) admission.release();
          return clean;
        },
        dispose:async () => {
          await binding.dispose();
          admission.release();
        }});
    } catch (error) {
      if (error?.code !== "NATIVE_CLEANUP_INCOMPLETE") admission.release();
      throw error;
    }
  };
}
