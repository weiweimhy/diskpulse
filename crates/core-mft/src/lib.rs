//! NTFS `$MFT` raw binary parser, flat Arena directory tree builder, and parallel fallback
//! filesystem walker for DiskPulse.
//!
//! Enforces the core NTFS & scanning invariants:
//! 1. Complete Record 0 (`$MFT`) Data Runs resolution, including fragmented `$MFT` overflow via
//!    resident or non-resident `$ATTRIBUTE_LIST (0x20)`.
//! 2. Mandatory Update Sequence Array (USA) Fixup verification and restoration on every record.
//! 3. Order-independent merging of extension records (`BaseFileRecordSegment != 0`) into base FRNs
//!    with sequence-number verification.
//! 4. Accurate physical allocation accounting via `CompressedSize` (offset `0x40`) for sparse and
//!    compressed files (such as `.vhdx`), `0` physical data bytes for resident files, and
//!    non-sparse Data Run fallback when needed.
//! 5. Flat Arena directory tree construction with FRN hard-link deduplication, OneDrive/cloud
//!    placeholder physical zeroing, name-surrogate reparse point anti-cycle guards, and seamless
//!    non-NTFS / restricted-handle parallel fallback (`jwalk` + `GetCompressedFileSizeW`).
//! 6. Anti-double-count ghost space reconciliation (`GetDiskFreeSpaceExW` conservation,
//!    `ghost_breakdown` VSS / volume reserved gap, and disjoint `system_highlights` with `.vhdx`
//!    sparse hole annotations).

pub mod accounting;
pub mod attributes;
pub mod boot_sector;
pub mod data_runs;
pub mod error;
pub mod fixup;
pub mod reader;
pub mod record;
pub mod scanner;
pub mod tree;
pub mod walker;
pub mod win32;
pub mod wire;

pub use accounting::{
    extract_system_highlights, parse_vss_size_bytes, parse_vssadmin_shadowstorage,
    query_vss_shadow_storage, reconcile_scan_result, reconcile_scan_result_with_space,
    reconcile_volume_summary, ReconcileInput, ReconcileOptions, VssStorageReport,
    DEFAULT_MAX_VHDX_HIGHLIGHTS,
};
pub use attributes::{
    decode_utf16le_lossy, is_cloud_placeholder_attributes, is_cloud_reparse_tag,
    is_name_surrogate_reparse_tag, parse_attribute_list, parse_file_name, parse_raw_attributes,
    parse_reparse_tag, parse_standard_information, AttributeBody, AttributeListEntry, FileNameAttr,
    FileNameNamespace, FileReference, NonResidentHeader, RawAttribute, StandardInformationAttr,
    ATTR_ATTRIBUTE_LIST, ATTR_BITMAP, ATTR_DATA, ATTR_END_MARKER, ATTR_FILE_NAME,
    ATTR_FLAG_COMPRESSED, ATTR_FLAG_ENCRYPTED, ATTR_FLAG_SPARSE, ATTR_INDEX_ALLOCATION,
    ATTR_INDEX_ROOT, ATTR_OBJECT_ID, ATTR_REPARSE_POINT, ATTR_SECURITY_DESCRIPTOR,
    ATTR_STANDARD_INFORMATION, ATTR_VOLUME_INFORMATION, ATTR_VOLUME_NAME, FILE_ATTR_COMPRESSED,
    FILE_ATTR_DIRECTORY, FILE_ATTR_OFFLINE, FILE_ATTR_PINNED, FILE_ATTR_RECALL_ON_DATA_ACCESS,
    FILE_ATTR_RECALL_ON_OPEN, FILE_ATTR_REPARSE_POINT, FILE_ATTR_SPARSE_FILE, FILE_ATTR_SYSTEM,
    FILE_ATTR_UNPINNED, IO_REPARSE_TAG_APPEXECLINK, IO_REPARSE_TAG_CLOUD,
    IO_REPARSE_TAG_CLOUD_MASK, IO_REPARSE_TAG_LX_SYMLINK, IO_REPARSE_TAG_MOUNT_POINT,
    IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_WOF, REPARSE_TAG_NAME_SURROGATE_BIT,
};
pub use boot_sector::{NtfsBootSector, BOOT_SECTOR_SIZE, NTFS_OEM_ID};
pub use data_runs::{map_vcn_to_lcn, non_sparse_cluster_count, parse_data_runs, DataRun};
pub use error::MftError;
pub use fixup::{
    apply_usa_fixup, encode_usa_fixup, BAAD_RECORD_MAGIC, FILE_RECORD_MAGIC, USA_SECTOR_SIZE,
};
pub use reader::{
    parse_mft_from_volume, parse_mft_from_volume_with_progress_and_cancel, parse_mft_with_layout,
    parse_mft_with_layout_with_progress_and_cancel, resolve_mft_layout, MftLayout, MftParseResult,
    MftParseStats, MftReadProgress, SeekVolumeReader, SliceVolumeReader, VolumeReader,
};
pub use record::{
    parse_fixup_applied_record, DataStream, FileRecordHeader, MergeStats, MftRecord,
    MftRecordMerger, ParsedRawRecord, RawDataExtent, FILE_RECORD_FLAG_IN_USE,
    FILE_RECORD_FLAG_IS_DIRECTORY, FIRST_USER_FRN, FRN_BADCLUS, FRN_EXTEND, FRN_MFT, FRN_ROOT_DIR,
};
pub use scanner::{
    scan_and_reconcile_volume, scan_and_reconcile_volume_with_progress_and_cancel,
    scan_from_volume_reader, scan_volume, scan_volume_with_progress_and_cancel,
    ReconciledVolumeScan, ScanOptions, ScanProgress, VolumeScanResult,
};
pub use tree::{
    build_tree_from_mft, filetime_to_unix_ms, system_time_to_unix_ms, ChildrenIter, DirectoryTree,
    NodeId, PreorderIter, TreeNode, TreeReconcileDelta, TreeStats, UsnTreePatchOp,
};
pub use walker::{
    walk_directory_tree, walk_directory_tree_with_progress_and_cancel, WalkOptions, WalkProgress,
};
pub use win32::{
    get_compressed_file_size, physical_size_or_fallback, query_file_identity, query_reparse_tag,
    query_volume_filesystem, query_volume_space, FileIdentity, VolumeFilesystemInfo,
    VolumeSpaceInfo, WindowsVolumeReader,
};
pub use wire::{
    decode_tree_binary, encode_tree_binary, BINARY_TREE_V1_MAGIC, BINARY_TREE_V1_VERSION,
    MAX_BINARY_TREE_NODES,
};
