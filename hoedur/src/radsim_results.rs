use emulator::radsim::RadsimDesyncInfo;
use emulator::StopReason;
use frametracer::{Address};
use crate::radsim::Fault;

#[derive(serde::Serialize, Debug, Clone)]
pub struct RadsimExhaustiveCampSingleRunResult {
    // pub bb_idx: u32,
    pub bb: Address,
    pub is_text: u8,
    pub result: u32,
    pub expected: u8,
    pub bb_desync_trace_idx: i64,
    pub bb_desync_bb: Address,
    pub bb_actual_bb: Address,
    pub mmio_read_desync_trace_idx: i64,
    pub mmio_read_desync_bb: Address,
    pub mmio_read_actual_bb: Address,
    pub mmio_write_desync_trace_idx: i64,
    pub mmio_write_desync_bb: Address,
    pub mmio_write_actual_bb: Address
}

#[derive(serde::Serialize, Debug, Clone)]
pub struct RadsimExhaustiveCampBBResult {
    pub bb_idx: usize,
    pub bb: Address,

    pub bitflips: u32,

    pub succ_no_desyncs: u32,
    pub succ_with_bb_desync: u32,
    pub succ_with_read_desync: u32,
    pub succ_with_write_desync: u32,
    pub succ_with_read_write_desync: u32,
    pub succ_with_full_desync: u32,
    pub succ_bb_desync_read_desync: u32,
    pub succ_bb_desync_write_desync: u32,

    pub fail_no_desyncs: u32,
    pub fail_with_bb_desync: u32,
    pub fail_with_read_desync: u32,
    pub fail_with_write_desync: u32,
    pub fail_with_read_write_desync: u32,
    pub fail_with_full_desync: u32,
    pub fail_bb_desync_read_desync: u32,
    pub fail_bb_desync_write_desync: u32,

    pub res_no_desyncs: u32,
    pub res_with_bb_desync: u32,
    pub res_with_read_desync: u32,
    pub res_with_write_desync: u32,
    pub res_with_read_write_desync: u32,
    pub res_with_full_desync: u32,
    pub res_bb_desync_read_desync: u32,
    pub res_bb_desync_write_desync: u32,

    pub runs_succ: u32,
    pub fault_runs: u32,

    pub bb_desync_faults: u32,
    pub mmio_read_faults: u32,
    pub mmio_write_faults: u32,

    pub reason_succ: u32,

    pub limit_reached: u32,
    pub infinite_sleep: u32,
    pub eoi: u32,
    pub exit_hook: u32,
    pub panic: u32,
    pub crash: u32,
    pub nx: u32,
    pub rom_write: u32,
    pub script: u32,
    pub reset: u32,
    pub shutdown: u32,
    pub abort: u32,
    pub user_exit: u32,

    pub desync_limit_reached: u32,
    pub desync_infinite_sleep: u32,
    pub desync_eoi: u32,
    pub desync_exit_hook: u32,
    pub desync_panic: u32,
    pub desync_crash: u32,
    pub desync_nx: u32,
    pub desync_rom_write: u32,
    pub desync_script: u32,
    pub desync_reset: u32,
    pub desync_shutdown: u32,
    pub desync_abort: u32,
    pub desync_user_exit: u32
}

impl RadsimExhaustiveCampBBResult {

    pub fn new(bb_idx: usize, bb: Address, bitflips: u32, expected_stop_reason: &StopReason) -> Self {
        Self{
            bb_idx,
            bb,
            bitflips,

            succ_no_desyncs: 0,
            succ_with_bb_desync: 0,
            succ_with_read_desync: 0,
            succ_with_write_desync: 0,
            succ_with_read_write_desync: 0,
            succ_with_full_desync: 0,
            succ_bb_desync_read_desync: 0,
            succ_bb_desync_write_desync: 0,

            fail_no_desyncs: 0,
            fail_with_bb_desync: 0,
            fail_with_read_desync: 0,
            fail_with_write_desync: 0,
            fail_with_read_write_desync: 0,
            fail_with_full_desync: 0,
            fail_bb_desync_read_desync: 0,
            fail_bb_desync_write_desync: 0,

            res_no_desyncs: 0,
            res_with_bb_desync: 0,
            res_with_read_desync: 0,
            res_with_write_desync: 0,
            res_with_read_write_desync: 0,
            res_with_full_desync: 0,
            res_bb_desync_read_desync: 0,
            res_bb_desync_write_desync: 0,

            runs_succ: 0,
            fault_runs: 0,

            bb_desync_faults: 0,
            mmio_read_faults: 0,
            mmio_write_faults: 0,

            reason_succ: RadsimRandomResultRow::stop_reason_to_id(expected_stop_reason),

            limit_reached: 0,
            infinite_sleep: 0,
            eoi: 0,
            exit_hook: 0,
            panic: 0,
            crash: 0,
            nx: 0,
            rom_write: 0,
            script: 0,
            reset: 0,
            shutdown: 0,
            abort: 0,
            user_exit: 0,

            desync_limit_reached: 0,
            desync_infinite_sleep: 0,
            desync_eoi: 0,
            desync_exit_hook: 0,
            desync_panic: 0,
            desync_crash: 0,
            desync_nx: 0,
            desync_rom_write: 0,
            desync_script: 0,
            desync_reset: 0,
            desync_shutdown: 0,
            desync_abort: 0,
            desync_user_exit: 0
        }
    }
    pub fn add_stop_reason(&mut self, stop_reason: &StopReason, expected_stop_reason: &StopReason,
                           is_bb_desync: bool, mmio_read_desync: bool, mmio_write_desync: bool)
    {
        let expected_run = stop_reason == expected_stop_reason;

        if !is_bb_desync && !mmio_read_desync && !mmio_write_desync {
            self.res_no_desyncs += 1;
            if expected_run {
                self.succ_no_desyncs += 1;
            } else {
                self.fail_no_desyncs += 1;
            }
        } else if is_bb_desync && !mmio_read_desync && !mmio_write_desync {
            self.res_with_bb_desync += 1;
            if expected_run {
                self.succ_with_bb_desync += 1;
            } else {
                self.fail_with_bb_desync += 1;
            }
        } else if !is_bb_desync && mmio_read_desync && !mmio_write_desync {
            self.res_with_read_desync += 1;
            if expected_run {
                self.succ_with_read_desync += 1;
            } else {
                self.fail_with_read_desync += 1;
            }
        } else if !is_bb_desync && !mmio_read_desync && mmio_write_desync {
            self.res_with_write_desync += 1;
            if expected_run {
                self.succ_with_write_desync += 1;
            } else {
                self.fail_with_write_desync += 1;
            }
        } else if !is_bb_desync && mmio_read_desync && mmio_write_desync {
            self.res_with_read_write_desync += 1;
            if expected_run {
                self.succ_with_read_write_desync += 1;
            } else {
                self.fail_with_read_write_desync += 1;
            }
        } else if is_bb_desync && mmio_read_desync && mmio_write_desync {
            self.res_with_full_desync += 1;
            if expected_run {
                self.succ_with_full_desync += 1;
            } else {
                self.fail_with_full_desync += 1;
            }
        } else if is_bb_desync && mmio_read_desync && !mmio_write_desync {
            self.res_bb_desync_read_desync += 1;
            if expected_run {
                self.succ_bb_desync_read_desync += 1;
            } else {
                self.fail_bb_desync_read_desync += 1;
            }
        } else if is_bb_desync && !mmio_read_desync && mmio_write_desync {
            self.res_bb_desync_write_desync += 1;
            if expected_run {
                self.succ_bb_desync_write_desync += 1;
            } else {
                self.fail_bb_desync_write_desync += 1;
            }
        }

        if expected_run {
            self.runs_succ += 1;
        } else {
            self.fault_runs += 1;
        }

        if is_bb_desync {
            self.bb_desync_faults += 1;
        }
        if mmio_read_desync {
            self.mmio_read_faults += 1;
        }
        if mmio_write_desync {
            self.mmio_write_faults += 1;
        }

        // Note: its "!is_desync"
        let _is_graceful = match (stop_reason, !is_bb_desync) {
            (StopReason::LimitReached(_), true) => { self.limit_reached += 1; true },
            (StopReason::LimitReached(_), false) => { self.desync_limit_reached += 1; true },
            (StopReason::InfiniteSleep, true) => { self.infinite_sleep += 1; true },
            (StopReason::InfiniteSleep, false) => { self.desync_infinite_sleep += 1; true },
            (StopReason::EndOfInput, true) => { self.eoi += 1; true },
            (StopReason::EndOfInput, false) => { self.desync_eoi += 1; true },
            (StopReason::ExitHook, true) => { self.exit_hook += 1; false },
            (StopReason::ExitHook, false) => { self.desync_exit_hook += 1; false },
            (StopReason::Panic, true) => { self.panic += 1; false },
            (StopReason::Panic, false) => { self.desync_panic += 1; false },
            (StopReason::Crash{..}, true) => { self.crash += 1; false },
            (StopReason::Crash{..}, false) => { self.desync_crash += 1; false },
            (StopReason::NonExecutable{..}, true) => { self.nx += 1; false },
            (StopReason::NonExecutable{..}, false) => { self.desync_nx += 1; false },
            (StopReason::RomWrite{..}, true)  => { self.rom_write += 1; false },
            (StopReason::RomWrite{..}, false)  => { self.desync_rom_write += 1; false },
            (StopReason::Script, true) => { self.script += 1; false },
            (StopReason::Script, false) => { self.desync_script += 1; false },
            (StopReason::Reset, true) => { self.reset += 1; false },
            (StopReason::Reset, false) => { self.desync_reset += 1; false },
            (StopReason::Shutdown, true) => { self.shutdown += 1; true},
            (StopReason::Shutdown, false) => { self.desync_shutdown += 1; true },
            (StopReason::Abort, true) => { self.abort += 1; false },
            (StopReason::Abort, false) => { self.desync_abort += 1; false },
            (StopReason::UserExitRequest, true) => { self.user_exit += 1; false },
            (StopReason::UserExitRequest, false) => { self.desync_user_exit += 1; false},
        };

    }
}

#[derive(serde::Serialize, Clone)]
pub struct RadsimRandomResultRow {
    pub input_id: usize,
    pub bitflips: u32,
    pub runs: u32,
    pub success_runs: u32,
    pub fault_runs: u32,

    pub reason_succ: u32,

    pub limit_reached: u32,
    pub infinite_sleep: u32,
    pub eoi: u32,
    pub exit_hook: u32,
    pub panic: u32,
    pub crash: u32,
    pub nx: u32,
    pub rom_write: u32,
    pub script: u32,
    pub reset: u32,
    pub shutdown: u32,
    pub abort: u32,
    pub user_exit: u32,

    pub desync_limit_reached: u32,
    pub desync_infinite_sleep: u32,
    pub desync_eoi: u32,
    pub desync_exit_hook: u32,
    pub desync_panic: u32,
    pub desync_crash: u32,
    pub desync_nx: u32,
    pub desync_rom_write: u32,
    pub desync_script: u32,
    pub desync_reset: u32,
    pub desync_shutdown: u32,
    pub desync_abort: u32,
    pub desync_user_exit: u32
}

impl RadsimRandomResultRow
{
    pub fn new(input_id: usize, bitflips: u32, runs: u32, expected_stop_reason: &StopReason) -> Self {
        RadsimRandomResultRow {
            input_id, bitflips, runs,
            success_runs: 0,
            fault_runs: 0,
            reason_succ: Self::stop_reason_to_id(expected_stop_reason),

            limit_reached: 0,
            infinite_sleep: 0,
            eoi: 0,
            exit_hook: 0,
            panic: 0,
            crash: 0,
            nx: 0,
            rom_write: 0,
            script: 0,
            reset: 0,
            shutdown: 0,
            abort: 0,
            user_exit: 0,

            desync_limit_reached: 0,
            desync_infinite_sleep: 0,
            desync_eoi: 0,
            desync_exit_hook: 0,
            desync_panic: 0,
            desync_crash: 0,
            desync_nx: 0,
            desync_rom_write: 0,
            desync_script: 0,
            desync_reset: 0,
            desync_shutdown: 0,
            desync_abort: 0,
            desync_user_exit: 0
        }
    }

    pub fn stop_reason_to_id(stop_reason: &StopReason) -> u32
    {
        match stop_reason {
            StopReason::LimitReached(_) => 0,
            StopReason::InfiniteSleep => 1,
            StopReason::EndOfInput => 2,
            StopReason::ExitHook => 3,
            StopReason::Panic => 4,
            StopReason::Crash{..} => 5,
            StopReason::NonExecutable{..} => 6,
            StopReason::RomWrite{..}  => 7,
            StopReason::Script => 8,
            StopReason::Reset => 9,
            StopReason::Shutdown => 10,
            StopReason::Abort => 11,
            StopReason::UserExitRequest => 12,
        }
    }

    pub fn add_stop_reason(&mut self, stop_reason: StopReason, is_desync: bool)
    {
        //  if is_desync { self.desync_limit_reached += 1 } else {
        // Note: its "!is_desync"
        match (stop_reason, !is_desync) {
            (StopReason::LimitReached(_), true) => { self.limit_reached += 1 },
            (StopReason::LimitReached(_), false) => { self.desync_limit_reached += 1 },
            (StopReason::InfiniteSleep, true) => { self.infinite_sleep += 1 },
            (StopReason::InfiniteSleep, false) => { self.desync_infinite_sleep += 1 },
            (StopReason::EndOfInput, true) => { self.eoi += 1; },
            (StopReason::EndOfInput, false) => { self.desync_eoi += 1; },
            (StopReason::ExitHook, true) => { self.exit_hook += 1; },
            (StopReason::ExitHook, false) => { self.desync_exit_hook += 1; },
            (StopReason::Panic, true) => { self.panic += 1; },
            (StopReason::Panic, false) => { self.desync_panic += 1; },
            (StopReason::Crash{..}, true) => { self.crash += 1; },
            (StopReason::Crash{..}, false) => { self.desync_crash += 1; },
            (StopReason::NonExecutable{..}, true) => { self.nx += 1; },
            (StopReason::NonExecutable{..}, false) => { self.desync_nx += 1; },
            (StopReason::RomWrite{..}, true)  => { self.rom_write += 1; },
            (StopReason::RomWrite{..}, false)  => { self.desync_rom_write += 1; },
            (StopReason::Script, true) => { self.script += 1; },
            (StopReason::Script, false) => { self.desync_script += 1; },
            (StopReason::Reset, true) => { self.reset += 1; },
            (StopReason::Reset, false) => { self.desync_reset += 1; },
            (StopReason::Shutdown, true) => { self.shutdown += 1; },
            (StopReason::Shutdown, false) => { self.desync_shutdown += 1; },
            (StopReason::Abort, true) => { self.abort += 1; },
            (StopReason::Abort, false) => { self.desync_abort += 1; },
            (StopReason::UserExitRequest, true) => { self.user_exit += 1; },
            (StopReason::UserExitRequest, false) => { self.desync_user_exit += 1; },
        }
    }
}

#[derive(serde::Serialize)]
pub struct RadsimRandomSingleRunResult
{
    pub input_id: usize,
    pub bitflips: u32,
    pub run_count: u32,
    pub expected_reason: u32,
    pub actual_reason: u32,
    pub run_successful: bool,
    pub recent_fault_bb_idx: u32,
    // pub fault_bb_idx: Vec<u32>,
    pub recent_fault_addr: u32,
    // pub fault_addrs: Vec<u32>,
    pub recent_fault_mask: u8,
    // pub fault_masks: Vec<u8>,
    pub desync_bb_expected: u32,
    pub desync_bb_actual: u32
}

impl RadsimRandomSingleRunResult
{
    pub fn new(input_id: usize, bitflips: u32, run_count: u32, expected_reason: &StopReason, actual_reason: &StopReason,
               run_successful: bool, recent_fault_bb_idx: u32, faults: &[Fault], desync: Option<RadsimDesyncInfo>)
               -> Self
    {
        let recent_fault = faults.last().unwrap();
        Self {
            input_id, bitflips, run_count,
            expected_reason: RadsimRandomResultRow::stop_reason_to_id(expected_reason),
            actual_reason: RadsimRandomResultRow::stop_reason_to_id(actual_reason),
            run_successful, recent_fault_bb_idx,
            // fault_addrs: faults.iter().map(|f| f.addr).collect(),
            recent_fault_addr: recent_fault.addr,
            recent_fault_mask: recent_fault.curr_val ^ recent_fault.fault_val,
            // fault_masks: faults.iter().map(|f| f.orig_val ^ f.fault_val).collect(),
            desync_bb_expected: desync.clone().map_or(0x0, |d| d.expected_bb.unwrap_or(0xffffffff)),
            desync_bb_actual: desync.map_or(0x0, |d| d.actual_bb),
        }
    }
}