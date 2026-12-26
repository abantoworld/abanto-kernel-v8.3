pub mod aima_unk;
pub mod nvme_multiqueue;

pub use aima_unk::{
    aima_dispatch_unikernel, aima_register_cxl_span, aima_total_cxl_bytes, AimaPoolDescriptor,
};
pub use nvme_multiqueue::{
    NvmeCqEntry, NvmeMultiQueueEngine, NvmePerCoreQueue, NvmeSqEntry, MAX_NVME_QUEUES,
};
