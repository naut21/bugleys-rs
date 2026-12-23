pub mod binary_info;
pub mod constants;
pub mod encode;

pub use binary_info::{BinaryInfo, WamEventEntry, WamEventPayload, WamValue};
pub use constants::{
    WamConstants, WamEventDef, WamGlobalDef, FLAG_BYTE, FLAG_EVENT, FLAG_EXTENDED, FLAG_FIELD,
    FLAG_GLOBAL, WAM_CONSTANTS,
};
pub use encode::encode_wam;
