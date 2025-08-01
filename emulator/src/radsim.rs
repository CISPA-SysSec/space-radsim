use std::fmt::Debug;
use anyhow::{Context, Result};
use frametracer::{Access, AccessTarget, AccessType};
use modeling::hardware::Input;
use qemu_rs::{Address, USize};
use crate::{Emulator, EmulatorData, EmulatorSnapshot};

#[derive(Debug)]
pub struct RadsimEmulatorConfig {
}

impl RadsimEmulatorConfig {
    pub fn new() -> Self {
        Self {  }
    }
}

#[derive(Debug, Clone)]
pub struct RadsimDesyncInfo
{
    pub trace_idx: usize,
    pub target_trace_idx: Option<usize>,
    pub expected_bb: Option<Address>,
    pub actual_bb: Address,
    pub last_seen_bb: Address
}

#[derive(Debug, Clone)]
pub struct RadsimMMIODesyncInfo
{
    pub mmio_read_idx: usize,
    pub expected_pc_addr: Option<Address>,
    pub expected_mmio_addr: Option<Address>,
    pub actual_mmio_addr: Address,
    pub actual_pc_addr: Address,
    pub last_seen_bb: Address
}

#[derive(Debug)]
pub struct RadsimEmulatorData {
    mode: RadsimEmuMode,

    current_snapshot: Option<EmulatorSnapshot>,
    root_snapshot: Option<EmulatorSnapshot>,
    root_snapshot_bb_offset: usize,
    root_snapshot_mmio_read_offset: usize,
    root_snapshot_mmio_write_offset: usize,

    bb_trace: Vec<Address>,
    target_bb_idx: usize,

    hook_mmio_reads: bool,
    mmio_read_trace: Vec<Access>,
    mmio_write_trace: Vec<Access>,

    pub ram_read_hook: Option<(Address, (Address, u8))>,

    do_early_exit_on_desync: bool,
    do_snapshot_at_checkpoint: bool,
    do_mmio_write_sync: bool,

    pub found_bb_desync: Option<RadsimDesyncInfo>,
    pub found_mmio_read_desync: Option<RadsimMMIODesyncInfo>,
    pub found_mmio_write_desync: Option<RadsimMMIODesyncInfo>,
    pub last_seen_pc: Address,
}

#[derive(Debug)]
pub enum RadsimEmuMode {
    SkipUntil,
    RunAndCheckDesync,
    SkipToBBEnforced,
    SkipToBBUnenforced
}

pub enum RadsimMMIORead {
    MMIORead(USize),
    EndOfInput,
    Desync
}

impl RadsimEmulatorData {
    pub fn new(_config: RadsimEmulatorConfig) -> Self {
        Self {
            mode: RadsimEmuMode::SkipUntil,
            target_bb_idx: 0,
            current_snapshot: None,
            root_snapshot: None,
            root_snapshot_bb_offset: 0,
            root_snapshot_mmio_read_offset: 0,
            root_snapshot_mmio_write_offset: 0,
            bb_trace: Vec::new(),
            hook_mmio_reads: false,
            ram_read_hook: None,
            mmio_read_trace: Vec::new(),
            mmio_write_trace: Vec::new(),
            do_early_exit_on_desync: true,
            do_snapshot_at_checkpoint: true,
            do_mmio_write_sync: false,
            found_bb_desync: None,
            found_mmio_read_desync: None,
            found_mmio_write_desync: None,
            last_seen_pc: 0,
        }
    }

    pub fn hook_all_bbs(&self) -> bool {
        true
    }

    pub fn set_bb_trace(&mut self, bb_trace: Vec<Address>) {
        log::info!("Setting bbs: {}", bb_trace.len());
        self.bb_trace = bb_trace;
        self.found_bb_desync = None;
        self.current_snapshot = None;
        self.target_bb_idx = 0;
    }

    pub fn set_mmio_read_trace(&mut self, mmio_trace: Vec<Access>) {
        log::info!("Setting {} MMIO reads", mmio_trace.len());
        self.mmio_read_trace = mmio_trace;
        self.found_mmio_read_desync = None;
    }

    pub fn set_mmio_write_trace(&mut self, mmio_trace: Vec<Access>) {
        log::info!("Setting {} MMIO reads", mmio_trace.len());
        self.mmio_write_trace = mmio_trace;
        self.found_mmio_write_desync = None;
    }

    pub fn set_mmio_reads_hooked(&mut self, hooked: bool) {
        self.hook_mmio_reads = hooked;
    }

    pub fn is_mmio_read_hooked(&self) -> bool {
        self.hook_mmio_reads
    }

    pub fn set_do_early_exit_on_desync(&mut self, do_exit: bool)
    {
        self.do_early_exit_on_desync = do_exit;
    }

    pub fn set_do_checkpoint_snapshots(&mut self, do_snapshots: bool)
    {
        self.do_snapshot_at_checkpoint = do_snapshots;
    }

    pub fn set_do_mmio_write_sync(&mut self, do_sync: bool)
    {
        self.do_mmio_write_sync = do_sync;
    }

    pub fn skip_to_bb_index(&mut self, target_bb_idx: usize) {
        assert!(target_bb_idx >= self.target_bb_idx, "Expected target_bb_idx ({}) to be >= than the previous index ({})", target_bb_idx, self.target_bb_idx);
        self.mode = RadsimEmuMode::SkipToBBEnforced;
        self.target_bb_idx = target_bb_idx;
    }

    pub fn skip_to_bb_index_unenforced(&mut self, target_bb_idx: usize) {
        assert!(target_bb_idx >= self.target_bb_idx, "Expected target_bb_idx ({}) to be >= than the previous index ({})", target_bb_idx, self.target_bb_idx);
        self.mode = RadsimEmuMode::SkipToBBUnenforced;
        self.target_bb_idx = target_bb_idx;
    }

    pub fn set_root_snapshot(&mut self, snapshot: EmulatorSnapshot) {
        log::info!("Setting root snapshot, bb_offset={}, mmio_offset={}", snapshot.counts.basic_block, snapshot.counts.mmio_read);
        self.root_snapshot_bb_offset = snapshot.counts.basic_block;
        self.root_snapshot_mmio_read_offset = snapshot.counts.mmio_read;
        self.root_snapshot_mmio_write_offset = snapshot.counts.mmio_write;
        self.current_snapshot = Some(snapshot.clone());
        self.root_snapshot = Some(snapshot);
    }

    pub fn set_snapshot(&mut self, snapshot: EmulatorSnapshot) {
        let current_bb_trace_index = snapshot.counts.basic_block - self.root_snapshot_bb_offset;
        log::trace!("Setting snapshot with trace idx: {}", current_bb_trace_index);
        self.current_snapshot = Some(snapshot);
    }

    pub fn restore_snapshot<I: 'static + Input + Debug>(&mut self, emulator: &mut Emulator<I>) -> Result<()> {
        // let current_bb_trace_index = emulator.emudata.borrow().counts.basic_block - self.root_snapshot_bb_offset;
        // log::trace!("Restoring snapshot @idx: {}", current_bb_trace_index);
        // if current_bb_trace_index > self.bb_trace.len() {
        //     log::warn!("Restored snapshot after exceeding trace lengths, idx={}/{}",
        //         current_bb_trace_index, self.bb_trace.len());
        // }
        emulator.snapshot_restore(self.current_snapshot.as_ref().context("no snapshot")?);
        self.target_bb_idx = 0;
        self.found_bb_desync = None;
        self.found_mmio_read_desync = None;
        self.found_mmio_write_desync = None;

        Ok(())
    }

    pub fn restore_root_snapshot<I: 'static + Input + Debug>(&mut self, emulator: &mut Emulator<I>) -> Result<()> {
        emulator.snapshot_restore(self.root_snapshot.as_ref().context("no root snapshot")?);
        self.target_bb_idx = 0;
        self.found_bb_desync = None;
        self.found_mmio_read_desync = None;
        self.found_mmio_write_desync = None;
        Ok(())
    }

    pub fn run_and_check_desync(&mut self) {
        self.mode = RadsimEmuMode::RunAndCheckDesync;
    }

    fn check_if_target_bb_reached<I: Input + Debug>(&mut self, pc: Address, emudata: &EmulatorData<I>,
                                                    do_snapshot: bool, assert_overshooting: bool)
        -> Result<bool>
    {
        let current_bb_trace_index = emudata.counts.basic_block - self.root_snapshot_bb_offset;

        if current_bb_trace_index == self.target_bb_idx {
            log::trace!("Snapshotting at BB 0x{:x}, current_bb_trace_index: {}/{} (target: {})",
                                 pc, current_bb_trace_index, self.bb_trace.len(), self.target_bb_idx);
            if do_snapshot {
                self.set_snapshot(emudata.snapshot_create()?);
            }
            self.mode = RadsimEmuMode::SkipUntil;
            Ok(true)
        } else if current_bb_trace_index > self.target_bb_idx {
            if assert_overshooting {
                assert!(current_bb_trace_index <= self.target_bb_idx, "trace index {} moved beyond target trace index {}",
                        current_bb_trace_index, self.target_bb_idx);
            }

            Ok(self.do_early_exit_on_desync)
        } else {
            Ok(false)
        }
    }

    fn check_for_desync(&mut self, current_bb_trace_index: usize, pc: Address, target_bb_idx: Option<usize>) -> bool
    {
        if current_bb_trace_index >= self.bb_trace.len() {
            log::trace!("Trace index exceeds trace lengths, idx: {}/{}, pc: 0x{:x}",
                        current_bb_trace_index, self.bb_trace.len(), pc);
            if self.found_bb_desync.is_none() {
                self.found_bb_desync = Some(RadsimDesyncInfo {
                    trace_idx: current_bb_trace_index,
                    target_trace_idx: target_bb_idx,
                    expected_bb: None,
                    actual_bb: pc,
                    last_seen_bb: self.last_seen_pc
                });
            }
            true
        } else if self.bb_trace[current_bb_trace_index] != pc {
            log::trace!("De-sync between trace and pc during bitflip campaign trace: 0x{:x}, idx: {}, pc: 0x{:x}",
                        self.bb_trace[current_bb_trace_index], current_bb_trace_index, pc);
            if self.found_bb_desync.is_none() {
                self.found_bb_desync = Some(RadsimDesyncInfo {
                    trace_idx: current_bb_trace_index,
                    target_trace_idx: target_bb_idx,
                    expected_bb: Some(self.bb_trace[current_bb_trace_index]),
                    actual_bb: pc,
                    last_seen_bb: self.last_seen_pc
                });
            }
            true
        } else {
            false
        }
    }

    pub(crate) fn on_hooked_bb<I: Input + Debug>(&mut self, pc: Address, emudata: &EmulatorData<I>) -> Result<bool> {
        let current_bb_trace_index = emudata.counts.basic_block - self.root_snapshot_bb_offset;

        let stop_exec = match self.mode {
            RadsimEmuMode::SkipUntil => {
                false
            },
            RadsimEmuMode::RunAndCheckDesync => {
                if self.check_for_desync(current_bb_trace_index, pc, None) {
                    self.do_early_exit_on_desync
                } else {
                    false
                }
            },
            RadsimEmuMode::SkipToBBEnforced => {
                assert_eq!(self.bb_trace[current_bb_trace_index], pc,
                           "De-sync between trace and pc during skipping, trace: 0x{:x}, idx: {}, pc: 0x{:x}, last_seen_pc: 0x{:x}",
                           self.bb_trace[current_bb_trace_index], current_bb_trace_index, pc, self.last_seen_pc);
                self.check_if_target_bb_reached(pc, emudata, self.do_snapshot_at_checkpoint, true)?
            },
            RadsimEmuMode::SkipToBBUnenforced => {
                if self.check_for_desync(current_bb_trace_index, pc, Some(self.target_bb_idx)) {
                    self.do_early_exit_on_desync
                } else {
                    self.check_if_target_bb_reached(pc, emudata, self.do_snapshot_at_checkpoint, false)?
                }
            }
        };

        self.last_seen_pc = pc;

        Ok(stop_exec)
    }

    pub(crate) fn on_hooked_mmio_read(&mut self, mmio_reads_count: usize, pc: Address, addr: Address, size: u8) -> Result<RadsimMMIORead> {
        let current_mmio_trace_read_index = mmio_reads_count - self.root_snapshot_mmio_read_offset;

        if current_mmio_trace_read_index >= self.mmio_read_trace.len() {
            return Ok(RadsimMMIORead::EndOfInput);
        }

        let expected_mmio_read = &self.mmio_read_trace[current_mmio_trace_read_index];
        assert_eq!(expected_mmio_read.access_type, AccessType::Read);
        assert_eq!(expected_mmio_read.target, AccessTarget::Mmio);

        if  expected_mmio_read.address != addr ||
            expected_mmio_read.size != size {
            if self.found_mmio_read_desync.is_none() {
                self.found_mmio_read_desync = Some(RadsimMMIODesyncInfo {
                    mmio_read_idx: current_mmio_trace_read_index,
                    expected_pc_addr: Some(expected_mmio_read.pc),
                    expected_mmio_addr: Some(expected_mmio_read.address),
                    actual_mmio_addr: addr,
                    actual_pc_addr: pc,
                    last_seen_bb: self.last_seen_pc
                });
            }
            if self.do_early_exit_on_desync {
                Ok(RadsimMMIORead::Desync)
            } else {
                Ok(RadsimMMIORead::MMIORead(expected_mmio_read.value))
            }
        } else {
            Ok(RadsimMMIORead::MMIORead(expected_mmio_read.value))
        }
    }

    pub(crate) fn on_hooked_mmio_write(&mut self, mmio_writes_count: usize, pc: Address, addr: Address, size: u8, value: USize) -> Result<bool> {
        if !self.do_mmio_write_sync {
            return Ok(false)
        }

        let current_mmio_trace_write_index = mmio_writes_count - self.root_snapshot_mmio_write_offset;

        if current_mmio_trace_write_index >= self.mmio_write_trace.len() {
            if self.found_mmio_write_desync.is_none() {
                self.found_mmio_write_desync = Some(RadsimMMIODesyncInfo{
                    mmio_read_idx: current_mmio_trace_write_index,
                    expected_pc_addr: None,
                    expected_mmio_addr: None,
                    actual_mmio_addr: addr,
                    actual_pc_addr: pc,
                    last_seen_bb: self.last_seen_pc
                });
            }
            return Ok(self.do_early_exit_on_desync)
        }

        let expected_mmio_write = &self.mmio_write_trace[current_mmio_trace_write_index];
        assert_eq!(expected_mmio_write.access_type, AccessType::Write);
        assert_eq!(expected_mmio_write.target, AccessTarget::Mmio);

        if  expected_mmio_write.address != addr ||
            expected_mmio_write.size != size ||
            expected_mmio_write.value != value {
            if self.found_mmio_write_desync.is_none() {
                self.found_mmio_write_desync = Some(RadsimMMIODesyncInfo {
                    mmio_read_idx: current_mmio_trace_write_index,
                    expected_pc_addr: Some(expected_mmio_write.pc),
                    expected_mmio_addr: Some(expected_mmio_write.address),
                    actual_mmio_addr: addr,
                    actual_pc_addr: pc,
                    last_seen_bb: self.last_seen_pc
                });
            }

            return Ok(self.do_early_exit_on_desync)
        }

        Ok(false)
    }

    pub(crate) fn on_run_finished<I: Input + Debug>(&mut self, emudata: &EmulatorData<I>) -> Result<()> {
        let current_mmio_trace_index = emudata.counts.mmio_read - self.root_snapshot_mmio_read_offset;
        let current_mmio_trace_write_index = emudata.counts.mmio_write - self.root_snapshot_mmio_write_offset;

        if self.hook_mmio_reads {
            if current_mmio_trace_index < self.mmio_read_trace.len() {
                if self.found_mmio_read_desync.is_none() {
                    self.found_mmio_read_desync = Some(RadsimMMIODesyncInfo {
                        mmio_read_idx: current_mmio_trace_index,
                        expected_pc_addr: None,
                        expected_mmio_addr: None,
                        actual_mmio_addr: self.mmio_read_trace[current_mmio_trace_index].address,
                        actual_pc_addr: self.mmio_read_trace[current_mmio_trace_index].pc,
                        last_seen_bb: 0
                    });
                }
            } else if current_mmio_trace_index > self.mmio_read_trace.len() {
                if self.found_mmio_read_desync.is_none() {
                    self.found_mmio_read_desync = Some(RadsimMMIODesyncInfo {
                        mmio_read_idx: current_mmio_trace_index,
                        expected_pc_addr: None,
                        expected_mmio_addr: None,
                        actual_mmio_addr: 0,
                        actual_pc_addr: 0,
                        last_seen_bb: 0
                    });
                }
            }
        }

        if self.do_mmio_write_sync {
            if current_mmio_trace_write_index < self.mmio_write_trace.len() {
                if self.found_mmio_write_desync.is_none() {
                    self.found_mmio_write_desync = Some(RadsimMMIODesyncInfo {
                        mmio_read_idx: current_mmio_trace_write_index,
                        expected_pc_addr: None,
                        expected_mmio_addr: None,
                        actual_mmio_addr: self.mmio_write_trace[current_mmio_trace_write_index].address,
                        actual_pc_addr: self.mmio_write_trace[current_mmio_trace_write_index].pc,
                        last_seen_bb: 0
                    });
                }
            } else if current_mmio_trace_write_index > self.mmio_write_trace.len() {
                if self.found_mmio_write_desync.is_none() {
                    self.found_mmio_write_desync = Some(RadsimMMIODesyncInfo {
                        mmio_read_idx: current_mmio_trace_write_index,
                        expected_pc_addr: None,
                        expected_mmio_addr: None,
                        actual_mmio_addr: 0,
                        actual_pc_addr: 0,
                        last_seen_bb: 0
                    });
                }
            }
        }

        Ok(())
    }
}

