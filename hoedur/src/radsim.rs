use std::{
    fmt::{Debug},
};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs::File;
use std::ops::Range;
use std::path::{PathBuf};
use std::sync::Arc;
use std::time::Instant;
use anyhow::{Context, Result};
use csv::Writer;
use archive::{Archive, MetaInfo};
use common::fs::decoder;
use common::{FxHashSet};
use common::hashbrown::HashSet;
use emulator::{EmulatorConfig, ExecutionResult, RunMode, StopReason};
use emulator::radsim::{RadsimEmulatorData};
use frametracer::{Access, AccessTarget, AccessType, Address, BasicBlock, Instruction, Trace, TraceEvent, TraceIter};
use frametracer::symbolizer::Symbolizer;
use fuzzer::{CorpusInputFile, IntoInputFileIter};
use modeling::input::{InputFile, InputId};
use qemu_rs::memory::MemoryMap;
use qemu_rs::{qcontrol, qcontrol_mut, USize};
use crate::{cli, Emulator};
use crate::cli::RadsimModeArguments;
use crate::radsim_results::{RadsimRandomSingleRunResult, RadsimRandomResultRow,
                            RadsimExhaustiveCampBBResult, RadsimExhaustiveCampSingleRunResult};
use csv::WriterBuilder;
use archive::common::CommonEntryKind;
use crate::coverage::{CoverageReport, InputCoverage};

#[derive(Debug, Clone)]
pub struct RadsimConfig {
    corpus_archive: PathBuf,
    trace_archive: PathBuf,
    pub(crate) prefix_input: Vec<PathBuf>,
    rad_seed: u64,
    mem_regions: Vec<String>,
    input_id: Option<HashSet<InputId>>,
    input_id_range: Option<Range<InputId>>,
    single_trace_mode: bool,
    emu_config: EmulatorConfig,

    pub skip_goal: Option<String>,
    pub elf_path: Option<PathBuf>,

    mode: RadsimConfigMode
}

#[derive(Debug, Clone)]
pub enum RadsimConfigMode  {
    Exhaustive(RadsimExhaustiveConfig),
    Random(RadsimRandomConfig),
    CrossTrace
}

#[derive(Debug, Clone)]
pub struct RadsimExhaustiveConfig {
    pub all_results_csv: PathBuf,
    pub ram_results_csv: PathBuf,
    pub txt_results_csv: PathBuf,
    pub bb_csv: Option<PathBuf>,
    pub faults_csv: Option<PathBuf>,

    pub chunks: u32,
    pub nth_chunk: u32,

    pub dry_run: bool,
    pub delay_inject: bool,
}

#[derive(Debug, Clone)]
pub struct RadsimRandomConfig  {
    pub results_csv: PathBuf,
    pub faults_csv: Option<PathBuf>,

    pub fault_range_start: u32,
    pub fault_range_end: u32,
    pub fault_runs: u32,
}

impl RadsimConfig {
    pub fn from_cli(args: cli::RadsimArguments, emu_config: EmulatorConfig) -> Result<Self> {
        fn opt_hashset<T: Eq + std::hash::Hash>(vec: Vec<T>) -> Option<HashSet<T>> {
            (!vec.is_empty()).then_some(vec.into_iter().collect())
        }

        Ok(Self {
            corpus_archive: args.corpus_archive,
            trace_archive: args.trace_archive,
            prefix_input: Vec::new(),
            rad_seed: args.rad_seed,
            mem_regions: args.mem_regions,
            input_id: opt_hashset(args.input_filter.input_id),
            input_id_range: match args.input_filter.input_id_range_start {
                Some(range_start) => {
                    Some(range_start .. args.input_filter.input_id_range_end.unwrap())
                }
                None => None
            },
            single_trace_mode: args.input_filter.single_trace,
            skip_goal: args.skip_goal,
            elf_path: args.elf_path,
            emu_config,
            mode: match args.mode {
                RadsimModeArguments::ExhaustiveBitflips {
                    all_results_csv,
                    ram_results_csv,
                    txt_results_csv,
                    bb_csv,
                    faults_csv,
                    chunks,
                    nth_chunk,
                    dry_run,
                    delay_inject
                } => RadsimConfigMode::Exhaustive(RadsimExhaustiveConfig {
                    all_results_csv, ram_results_csv, txt_results_csv, bb_csv, faults_csv, chunks,
                    nth_chunk, dry_run, delay_inject
                }),
                RadsimModeArguments::RandomBitflips {
                    results_csv,
                    faults_csv,
                    fault_range_start,
                    fault_range_end,
                    fault_runs } => RadsimConfigMode::Random(RadsimRandomConfig {
                    results_csv, faults_csv, fault_range_start, fault_range_end,
                    fault_runs
                }),
                RadsimModeArguments::CrossTrace { } => RadsimConfigMode::CrossTrace
            }
        })
    }
}


type BBRamReadsList = Vec<(Address, Vec<Access>)>;

#[derive(Debug)]
pub struct RadsimRunner {
    config: RadsimConfig,
    radsim_emu_data: Arc<RefCell<RadsimEmulatorData>>
}

fn get_trace_id(trace: &Trace) -> Option<usize>
{
    trace
        .events
        .iter()
        .find_map(|event| match event {
            TraceEvent::Run(run) => Some(run.id),
            _ => None,
        })
}

impl RadsimRunner {
    pub fn new(config: RadsimConfig, radsim_emu_data: Arc<RefCell<RadsimEmulatorData>>) -> Self {
        RadsimRunner { config, radsim_emu_data }
    }

    pub fn load_trace_reads(&self, trace: &Trace, target_regions: &Vec<MemoryMap>) -> Result<(BBRamReadsList, Vec<Access>, Vec<Access>)> {
        let is_addr_tracked =
            |addr: Address| target_regions.iter().any(
                |map| (addr >= map.region.address) && (addr < map.region.address + map.region.size));

        let mut bb_reads_list: BBRamReadsList = Vec::new();
        let mut current_bb_addr: Address = 0;
        let mut is_first_bb = true;
        let mut ram_reads = Vec::new();
        let mut mmio_reads = Vec::new();
        let mut mmio_writes = Vec::new();

        for event in &trace.events {
            match &event {
                TraceEvent::BasicBlock(BasicBlock { pc, ra: _}) => {
                    if is_first_bb {
                        is_first_bb = false;
                    } else {
                        bb_reads_list.push((current_bb_addr, ram_reads));
                    }

                    current_bb_addr = *pc;
                    ram_reads = Vec::new();
                },
                TraceEvent::Instruction(Instruction { pc }) => {
                    assert!(*pc >= current_bb_addr);

                    if !is_addr_tracked(*pc) {
                        continue;
                    }

                    // Let's find out if the instruction is two or four bytes
                    // Reference: https://class.ece.iastate.edu/cpre288/resources/docs/Thumb-2SupplementReferenceManual.pdf
                    let instr_value_le = qcontrol().read::<u32, 4>(*pc)?;
                    let instr_value = instr_value_le.to_be();

                    // If the instruction starts with
                    // 11101 or 1111 it's a 32 bit instruction
                    let is_32_bit_instr =
                        |val: USize| (((val >> 19) & 0b11101) == 0b11101) || (((val >> 20) & 0b1111) == 0b1111);

                    let (instr_len, instr_value) =
                        if is_32_bit_instr(instr_value) { (4, qcontrol().read::<u32, 4>(*pc)?) } else { (2, qcontrol().read::<u16, 2>(*pc)? as u32) };

                    ram_reads.push(Access {
                        target: AccessTarget::Rom, // TODO radsim: Replace this with a proper AccessTarget::Text
                        access_type: AccessType::Read,
                        size: instr_len,
                        pc: *pc,
                        address: *pc,
                        value: instr_value
                    })
                },
                TraceEvent::Access(acc @ Access {
                    target: AccessTarget::Ram,
                    access_type: AccessType::Read,
                    size: _, pc, address, value: _
                }) => {
                    assert!(*pc >= current_bb_addr);

                    if !is_addr_tracked(*address) {
                        continue;
                    }

                    ram_reads.push(acc.clone());
                },
                TraceEvent::Access(acc @ Access {
                    target: AccessTarget::Mmio,
                    access_type: AccessType::Read,
                    size: _, pc, address: _, value: _
                }) => {
                    assert!(*pc >= current_bb_addr);
                    mmio_reads.push(acc.clone());
                },
                TraceEvent::Access(acc @ Access {
                    target: AccessTarget::Mmio,
                    access_type: AccessType::Write,
                    size: _, pc, address: _, value: _
                }) => {
                    assert!(*pc >= current_bb_addr);
                    mmio_writes.push(acc.clone());
                },
                _ => {}
            }
        }

        bb_reads_list.push((current_bb_addr, ram_reads));

        Ok((bb_reads_list, mmio_reads, mmio_writes))
    }

    pub fn run(&mut self, mut emulator: Emulator, coverage: FxHashSet<qemu_rs::Address>) -> Result<()> {
        log::info!("Radiating these regions: {:?}", self.config.mem_regions);

        let corpus_archive_path = self.config.corpus_archive.clone();
        log::info!("Loading corpus archive {:?} ...", corpus_archive_path);
        let mut corpus_archive = Archive::from_reader(decoder(&corpus_archive_path)?);
        let corpus = corpus_archive.iter()?.input_files();
        let trace_arch = self.config.trace_archive.clone();
        let mut stream = decoder(&trace_arch).context("Failed to decode trace")?;
        let mut error = false;
        let meta = Archive::from_reader(decoder(&corpus_archive_path)?)
            .iter::<CommonEntryKind>()?
            .meta();

        // pre-input snapshot
        let pre_input_snapshot = emulator
            .snapshot_create()
            .context("Failed to create pre-input snapshot")?;

        self.radsim_emu_data.borrow_mut().set_root_snapshot(pre_input_snapshot.clone());

        let mut csv_writes = match &self.config.mode {
            RadsimConfigMode::Exhaustive(_exhaust_config) => None,
            RadsimConfigMode::Random(random_config) => {
                let result_wtr = WriterBuilder::new().has_headers(true)
                    .from_path(&random_config.results_csv)?;

                let fault_wtr = random_config.faults_csv.clone()
                    .map(|p| WriterBuilder::new().has_headers(true).from_path(p)).transpose()?;

                Some((result_wtr, fault_wtr))
            },
            RadsimConfigMode::CrossTrace => None
        };

        if self.config.single_trace_mode {
            let mut trace_iter = TraceIter::new(&mut stream);
            let pre_input_trace = trace_iter.next().expect("missing trace 0")?;
            let single_trace = trace_iter.next().expect("missing single trace")?;
            let trace_input_id = get_trace_id(&single_trace).context("single trace misses id")?;

            let single_entry = corpus.into_iter().find_map(|entry| match entry {
                Ok(entry) =>
                    if *entry.input.id() == trace_input_id { Some(entry) } else { None },
                Err(err) => {
                    error = true;
                    log::error!("{err:?}");
                    None
                }
            }).expect("Cannot find matching corpus to id");

            let input_id = single_entry.input.id();

            match self.config.mode {
                RadsimConfigMode::Exhaustive(_) |
                RadsimConfigMode::Random(_) => {
                    self.run_bitflip_campaign(&mut emulator, input_id, &single_entry.input, &single_trace,
                                              &mut csv_writes)?;
                },
                RadsimConfigMode::CrossTrace => {
                    let mut report = CoverageReport::new("TEST".to_string());

                    // First MMIO / prefix coverage
                    report.add_coverage(InputCoverage::empty_input(coverage));

                    self.run_cross_corpus(&mut emulator, input_id, single_entry,
                                          pre_input_trace, &single_trace, &mut report, &meta)?;
                }
            }
        } else {
            for (trace, entry) in TraceIter::new(&mut stream).skip(1).zip(corpus) {
                common::exit::signal_exit_point()?;

                let trace = trace.context("failed to load trace")?;
                // get input
                let (input, _, _) = match entry {
                    Ok(entry) => (entry.input, entry.category, entry.timestamp),
                    Err(err) => {
                        error = true;
                        log::error!("{err:?}");
                        continue;
                    }
                };
                let input_id = input.id();

                // get trace id
                let trace_id = trace
                    .events
                    .iter()
                    .find_map(|event| match event {
                        TraceEvent::Run(run) => Some(run.id),
                        _ => None,
                    })
                    .unwrap_or_default();

                assert_eq!(*input_id, trace_id, "Trace and corpus ID are not matching");

                log::info!("Loading trace {}", *input_id);

                let mut input_is_included = self.config.input_id.is_none() && self.config.input_id_range.is_none();
                // select input by id
                if let Some(input_filter) = &self.config.input_id {
                    if input_filter.contains(&input_id) {
                        input_is_included = true;
                    } else {
                        log::debug!("Maybe skipping un-selected input {}", *input_id);
                    }
                }

                if let Some(input_id_range) = &self.config.input_id_range {
                    if input_id_range.contains(&input_id) {
                        input_is_included = true;
                    } else {
                        log::debug!("Skipping not-in-range input {}", *input_id);
                    }
                }

                if !input_is_included {
                    continue;
                }

                // // apply input category filter, TODO: hardcoded, only use not crashing regular input for now
                // if let Some(input_filter) = Some(vec![InputCategory::Input]) {
                //     if !input_filter.contains(&category) {
                //         log::debug!("Skipping input {} in category {category:?}", *input_id);
                //         continue;
                //     }
                // }

                if self.run_bitflip_campaign(&mut emulator, input_id, &input, &trace,
                                             &mut csv_writes)? {
                    break
                }
            }
        }
        if error {
            log::error!(
                "Failed to execute all input files in corpus archive {:?}",
                corpus_archive_path
            );
        }

        Ok(())
    }

    fn run_bitflip_campaign(&mut self, emulator: &mut Emulator, input_id: InputId, input: &InputFile,
                            trace: &Trace, csv_writes: &mut Option<(Writer<File>, Option<Writer<File>>)>)
                            -> Result<bool>
    {
        let allowed_region_names = FxHashSet::from_iter(self.config.mem_regions.iter().cloned());

        let target_regions: Vec<_> = self.config.emu_config.target.memory_maps.clone().into_iter().filter(
            |map| match &map.name {
                Some(name) => allowed_region_names.contains(name),
                None => false
            }
        ).collect();

        for region in &target_regions {
            log::info!("{:?}: 0x{:x} (sz: 0x{:x})", region.name, region.region.address, region.region.size);
        }

        let skip_goal = self.get_skip_goal_addr()?.context("Could not find skip goal symbol")?;

        let (accesses_per_bb, mmio_reads, mmio_writes) = self.load_trace_reads(&trace, &target_regions)?;

        log::info!("Running input {} ...", *input_id);

        let now = Instant::now();

        let input_rad_seed = self.config.rad_seed + ((*input_id as u64) * 10_000_000);

        let stop_exec = match &self.config.mode {
            RadsimConfigMode::Exhaustive(exhaust_config) => {
                let replace_input_id_template =
                    |p: &PathBuf| p.to_str().unwrap().to_string().replace("_INPUT_ID_", &input_id.to_string());

                let mut all_result_wtr = WriterBuilder::new().has_headers(true)
                    .from_path(&replace_input_id_template(&exhaust_config.all_results_csv))?;
                let mut ram_result_wtr = WriterBuilder::new().has_headers(true)
                    .from_path(&replace_input_id_template(&exhaust_config.ram_results_csv))?;
                let mut text_result_wtr = WriterBuilder::new().has_headers(true)
                    .from_path(&replace_input_id_template(&exhaust_config.txt_results_csv))?;

                let mut bb_wtr = exhaust_config.bb_csv.clone()
                    .map(|p| WriterBuilder::new().has_headers(true).from_path(
                        replace_input_id_template(&p)
                    )).transpose()?;

                let mut fault_wtr = exhaust_config.faults_csv.clone()
                    .map(|p| WriterBuilder::new().has_headers(true).from_path(
                        replace_input_id_template(&p)
                    )).transpose()?;

                self.run_exhaustive_bitflips(
                    emulator, &input, accesses_per_bb, mmio_reads, mmio_writes,
                    skip_goal, exhaust_config,
                    &mut all_result_wtr,
                    &mut ram_result_wtr,
                    &mut text_result_wtr,
                    &mut bb_wtr,
                    &mut fault_wtr)?;

                log::info!("Stopping after single input...");

                true
            },
            RadsimConfigMode::Random(random_config) => {
                let (result_wtr, fault_wtr) = csv_writes.as_mut().context("csv writes are not allocated")?;

                self.run_random_bitflips(
                    *input_id, emulator, &input, &accesses_per_bb, mmio_reads, &target_regions,
                    random_config, skip_goal, result_wtr, fault_wtr, input_rad_seed)?;

                false
            },
            RadsimConfigMode::CrossTrace => {
                unreachable!("Cross trace called in bitflip campaign")
            }
        };

        let elapsed = now.elapsed();
        log::info!("Executed input in {:.2?}, recorded {} results", elapsed, 0);

        Ok(stop_exec)
    }

    fn run_cross_corpus(&mut self, emulator: &mut Emulator, input_id: InputId, entry: CorpusInputFile,
                        pre_input_trace: Trace, trace: &Trace, report: &mut CoverageReport, meta: &Option<MetaInfo>) -> Result<()>
    {
        // let commit = meta.as_ref().map(|meta| meta.git_version());
        // let meta_timestamp = meta.as_ref().map(|meta| meta.timestamp());

        let (_, mut pre_input_mmio_reads, mut pre_input_mmio_writes) = self.load_trace_reads(&pre_input_trace, &Vec::new())?;
        let (_, mmio_reads, mmio_writes) = self.load_trace_reads(&trace, &Vec::new())?;

        pre_input_mmio_reads.extend(mmio_reads);
        pre_input_mmio_writes.extend(mmio_writes);
        let mmio_reads = pre_input_mmio_reads;
        let _mmio_writes = pre_input_mmio_writes;

        log::info!("Loaded {} mmio reads", mmio_reads.len());

        let CorpusInputFile {
            timestamp,
            category: _,
            input,
        } = entry;

        // // relative timestamp
        // let relative_timestamp = match meta_timestamp {
        //     Some(meta_timestamp) if timestamp >= meta_timestamp => timestamp - meta_timestamp,
        //     Some(meta_timestamp) => {
        //         log::error!(
        //             "Input file timestamp {} earlier then archive meta info timestamp {}",
        //             timestamp,
        //             meta_timestamp
        //         );
        //         timestamp
        //     }
        //     None => {
        //         log::error!("Corpus archive MetaInfo missing");
        //         timestamp
        //     }
        // };

        self.radsim_emu_data.borrow_mut().set_mmio_read_trace(mmio_reads);
        self.radsim_emu_data.borrow_mut().set_mmio_reads_hooked(true);
        self.radsim_emu_data.borrow_mut().set_do_early_exit_on_desync(true);

        log::info!("Running input {} ...", *input_id);
        let result = emulator.run(input, RunMode::Leaf)?;
        log::trace!("result = {:#x?}", result);
        log::info!("Result: {}", result);

        if let Some(ref bb_desync) = self.radsim_emu_data.borrow().found_bb_desync {
            log::error!("BB Desync: {:?}", bb_desync);
        }

        if let Some(ref mmio_desync) = self.radsim_emu_data.borrow().found_mmio_read_desync {
            log::error!("MMIO Read Desync: {:?}", mmio_desync);
        }

        // report.add_coverage(InputCoverage::new(
        //     input_id,
        //     relative_timestamp,
        //     result.stop_reason,
        //     result.bugs,
        //     result.coverage.unwrap(),
        // ));

        self.radsim_emu_data.borrow_mut().restore_root_snapshot(emulator)?;

        Ok(())
    }

    fn advance_emu_unchecked_unenforced(&self, input: InputFile, bb_trace_idx: usize, emulator: &mut Emulator) -> Result<ExecutionResult<InputFile>>
    {
        self.radsim_emu_data.borrow_mut().skip_to_bb_index_unenforced(bb_trace_idx);
        let result = emulator
            .run(input, RunMode::Leaf)
            .context("run emulator")?;

        Ok(result)
    }

    fn advance_emu_checked_enforced(&self, input: InputFile, bb_trace_idx: usize, emulator: &mut Emulator) -> Result<InputFile>
    {
        self.radsim_emu_data.borrow_mut().skip_to_bb_index(bb_trace_idx);
        let result = emulator
            .run(input, RunMode::Leaf)
            .context("run emulator")?;

        assert_eq!(result.stop_reason, StopReason::Script,
                   "Enforced advance failed, bb_trace_idx={}, last_seen_pc: 0x{:x}",
                   bb_trace_idx,
                   self.radsim_emu_data.borrow().last_seen_pc
        );

        // update input for next run (don't run from start)
        Ok(result.hardware.input)
    }

    fn get_starting_offset(&self, skip_goal: u32, accesses_per_bb: &BBRamReadsList) -> Result<usize>
    {
        accesses_per_bb.iter().enumerate()
            .find_map(|(i, (bb, _))| if *bb == skip_goal { Some(i) } else { None } )
            .context("cannot find starting offset")
    }

    fn get_skip_goal_addr(&self) -> Result<Option<Address>>
    {
        if let Some(ref skip_goal) = self.config.skip_goal {
            assert!(self.config.elf_path.is_some());
            let elf_path = self.config.elf_path.as_ref().unwrap();
            let symbolizer = Symbolizer::from_paths(vec![elf_path].iter())?;
            let addr = symbolizer.resolve_symbol(skip_goal).next().unwrap().address()-1;
            Ok(Some(addr as Address))
        } else {
            Ok(None)
        }
    }

    pub fn run_exhaustive_bitflips(&self, emulator: &mut Emulator, root_input: &InputFile,
                                   accesses_per_bb: BBRamReadsList,
                                   mmio_reads: Vec<Access>,
                                   mmio_writes: Vec<Access>,
                                   skip_goal: u32,
                                   exhaustive_config: &RadsimExhaustiveConfig,
                                   all_result_wtr: &mut Writer<std::fs::File>,
                                   ram_result_wtr: &mut Writer<std::fs::File>,
                                   text_result_wtr: &mut Writer<std::fs::File>,
                                   bb_wtr: &mut Option<Writer<std::fs::File>>,
                                   fault_wtr: &mut Option<Writer<std::fs::File>>)
                                   -> Result<()>
    {
        let n_chunks = exhaustive_config.chunks as usize;
        let nth_chunk = exhaustive_config.nth_chunk as usize;
        let do_delayed_inject = exhaustive_config.delay_inject;

        self.radsim_emu_data.borrow_mut().set_bb_trace(
            accesses_per_bb.iter().map(|(bb, _)| *bb).collect::<Vec<Address>>()
        );
        self.radsim_emu_data.borrow_mut().set_mmio_read_trace(mmio_reads);
        self.radsim_emu_data.borrow_mut().set_mmio_write_trace(mmio_writes);
        self.radsim_emu_data.borrow_mut().set_mmio_reads_hooked(true);
        self.radsim_emu_data.borrow_mut().set_do_mmio_write_sync(true);

        self.radsim_emu_data.borrow_mut().restore_root_snapshot(emulator)?;
        // qemu_rs::force_flush_tb_code();

        let starting_offset = self.get_starting_offset(skip_goal, &accesses_per_bb)?;

        self.radsim_emu_data.borrow_mut().set_do_early_exit_on_desync(true);
        self.radsim_emu_data.borrow_mut().set_do_checkpoint_snapshots(false);
        self.radsim_emu_data.borrow_mut().run_and_check_desync();
        let expected_run_result = emulator
            .run(root_input.clone(), RunMode::Leaf)
            .context("run emulator")?;
        assert_ne!(expected_run_result.stop_reason, StopReason::Script,
                   "bb de-sync: {:?}, mmio read de-sync: {:?}, mmio write de-sync: {:?}",
                   self.radsim_emu_data.borrow().found_bb_desync,
                   self.radsim_emu_data.borrow().found_mmio_read_desync,
                   self.radsim_emu_data.borrow().found_mmio_write_desync,
        );

        let total_bbs = accesses_per_bb.len();
        let bb_iter = accesses_per_bb.into_iter()
            .enumerate()
            .skip(starting_offset)
            .skip_while(|(_, (bb, accesses))| *bb == 0 || accesses.is_empty())
            .collect::<Vec<(usize, (Address, Vec<Access>))>>();

        let chunk_size = bb_iter.len() / n_chunks;
        let bb_chunks = bb_iter.chunks(chunk_size);
        let bb_chunk_iter = bb_chunks.skip(nth_chunk).next().unwrap();

        log::info!("Processing chunk {}/{}, bb range={}..{} (max={})", nth_chunk, n_chunks,
            bb_chunk_iter.first().unwrap().0, bb_chunk_iter.last().unwrap().0, total_bbs);

        self.radsim_emu_data.borrow_mut().restore_root_snapshot(emulator)?;

        let mut input = root_input.clone();
        let mut start_now = Instant::now();

        self.radsim_emu_data.borrow_mut().set_do_early_exit_on_desync(false);

        let mut total_bitflip_counter = 0;
        let mut chunk_bitflip_counter = 0;
        for (bb_trace_dx, (bb, accesses)) in bb_chunk_iter {
            // if *bb_trace_dx != 98018 {
            //     continue;
            // }

            let total_num_bitflips = accesses.iter().map(|acc| acc.size as u32).sum::<u32>() * 8;
            let text_num_bitflips = accesses.iter()
                .filter_map(|acc| if acc.target == AccessTarget::Rom { Some(acc.size as u32) } else { None } )
                .sum::<u32>() * 8;
            let ram_num_bitflips = accesses.iter()
                .filter_map(|acc| if acc.target == AccessTarget::Ram { Some(acc.size as u32) } else { None } )
                .sum::<u32>() * 8;

            // TODO: Fix total number of bitflips
            log::trace!("Proceeding to bb_trace_idx: {}, bb: 0x{:x}, total bitflips: {}", bb_trace_dx, bb, total_num_bitflips);

            let now = Instant::now();
            self.radsim_emu_data.borrow_mut().set_do_checkpoint_snapshots(true);
            input = self.advance_emu_checked_enforced(input, *bb_trace_dx, emulator)?;

            self.radsim_emu_data.borrow_mut().set_do_checkpoint_snapshots(false);
            self.radsim_emu_data.borrow_mut().run_and_check_desync();

            let mut bb_total_result = RadsimExhaustiveCampBBResult::new(
                *bb_trace_dx, *bb, total_num_bitflips, &expected_run_result.stop_reason);
            let mut bb_ram_result = RadsimExhaustiveCampBBResult::new(
                *bb_trace_dx, *bb, ram_num_bitflips, &expected_run_result.stop_reason);
            let mut bb_text_result = RadsimExhaustiveCampBBResult::new(
                *bb_trace_dx, *bb, text_num_bitflips, &expected_run_result.stop_reason);

            // We now do an exhaustive bitflip campaign for every accessed bit
            let mut bitflip_counter = 0;
            let accesses_to_bitflip = if exhaustive_config.dry_run { Vec::new() } else { accesses.clone() };
            for fault in ExhaustiveFaultManager::new(accesses_to_bitflip) { // .collect::<Vec<Fault>>().into_iter().skip(62).rev().skip(1).rev()
                log::trace!("Applying fault {:x} -> {:x} @ 0x{:x}", fault.curr_val, fault.fault_val, fault.addr);

                // Only reset the TB if it was a text flip
                if fault.is_text {
                    fault.apply_fault()?;
                    qemu_rs::force_flush_tb_code();
                } else {
                    if do_delayed_inject {
                        self.radsim_emu_data.borrow_mut().ram_read_hook = Some((fault.pc.unwrap(), (fault.addr, fault.fault_val)));
                    } else {
                        fault.apply_fault()?;
                    }
                }

                // Run emulation with the fault
                let result = emulator
                    .run(input.clone(), RunMode::Leaf)
                    .context("run emulator")?;
                let result_stop_reason = result.stop_reason;

                bitflip_counter += 1;
                total_bitflip_counter += 1;
                chunk_bitflip_counter += 1;

                bb_total_result.add_stop_reason(
                    &result_stop_reason,
                    &expected_run_result.stop_reason,
                    self.radsim_emu_data.borrow().found_bb_desync.is_some(),
                    self.radsim_emu_data.borrow().found_mmio_read_desync.is_some(),
                    self.radsim_emu_data.borrow().found_mmio_write_desync.is_some()
                );

                if fault.is_text { &mut bb_text_result } else { &mut bb_ram_result }.
                    add_stop_reason(
                        &result_stop_reason,
                        &expected_run_result.stop_reason,
                        self.radsim_emu_data.borrow().found_bb_desync.is_some(),
                        self.radsim_emu_data.borrow().found_mmio_read_desync.is_some(),
                        self.radsim_emu_data.borrow().found_mmio_write_desync.is_some()
                    );

                // if let Some(fault_wtr) = fault_wtr {
                //     let single_run_result = RadsimRandomSingleRunResult::new(
                //         input_id, num_faults, i, &expected_run_result.stop_reason, &stop_reason, was_expected,
                //         last_bb_trace_fault_idx as u32, &fault_manager.faults,
                //         self.radsim_emu_data.borrow().found_bb_desync.clone()
                //     );
                //
                //     fault_wtr.serialize(single_run_result)?;
                // }

                if let Some(bb_wtr) = bb_wtr {
                    bb_wtr.serialize(RadsimExhaustiveCampSingleRunResult {
                        bb: *bb,
                        is_text: if fault.is_text { 1 } else { 0 },
                        result: RadsimRandomResultRow::stop_reason_to_id(&result_stop_reason),
                        expected: if result_stop_reason == expected_run_result.stop_reason { 1 } else { 0 },
                        bb_desync_trace_idx: self.radsim_emu_data.borrow().found_bb_desync.as_ref().map(|d| d.trace_idx as i64).unwrap_or(0),
                        bb_desync_bb: self.radsim_emu_data.borrow().found_bb_desync.as_ref().map(|d| d.last_seen_bb).unwrap_or(0),
                        bb_actual_bb: self.radsim_emu_data.borrow().found_bb_desync.as_ref().map(|d| d.actual_bb).unwrap_or(0),
                        mmio_read_desync_trace_idx: self.radsim_emu_data.borrow().found_mmio_read_desync.as_ref().map(|d| d.mmio_read_idx as i64).unwrap_or(0),
                        mmio_read_desync_bb: self.radsim_emu_data.borrow().found_mmio_read_desync.as_ref().map(|d| d.last_seen_bb).unwrap_or(0),
                        mmio_read_actual_bb: self.radsim_emu_data.borrow().found_mmio_read_desync.as_ref().map(|d| d.actual_pc_addr).unwrap_or(0),
                        mmio_write_desync_trace_idx: self.radsim_emu_data.borrow().found_mmio_write_desync.as_ref().map(|d| d.mmio_read_idx as i64).unwrap_or(0),
                        mmio_write_desync_bb: self.radsim_emu_data.borrow().found_mmio_write_desync.as_ref().map(|d| d.last_seen_bb).unwrap_or(0),
                        mmio_write_actual_bb: self.radsim_emu_data.borrow().found_mmio_write_desync.as_ref().map(|d| d.actual_pc_addr).unwrap_or(0),
                    })?;
                }

                self.radsim_emu_data.borrow_mut().restore_snapshot(emulator)?;

                fault.clear_fault()?;
                if fault.is_text {
                    qemu_rs::force_flush_tb_code();
                }
            }

            all_result_wtr.serialize(bb_total_result)?;
            ram_result_wtr.serialize(bb_ram_result)?;
            text_result_wtr.serialize(bb_text_result)?;

            if bb_trace_dx % 100 == 0 {
                log::info!("Arrived at {}/{}, BB=0x{:x} with {} bitflips (total={}) in {:.2?}",
                    bb_trace_dx, total_bbs, bb, chunk_bitflip_counter, total_bitflip_counter, start_now.elapsed());
                start_now = Instant::now();
                chunk_bitflip_counter = 0;
                all_result_wtr.flush()?;
                ram_result_wtr.flush()?;
                text_result_wtr.flush()?;

                if let Some(bb_wtr) = bb_wtr {
                    bb_wtr.flush()?;
                }
                if let Some(fault_wtr) = fault_wtr {
                    fault_wtr.flush()?;
                }
            }

            let elapsed = now.elapsed();
            log::trace!("Performed {} bitflips for BB 0x{:x} in {:.2?}", bitflip_counter, *bb, elapsed);
        }

        all_result_wtr.flush()?;
        ram_result_wtr.flush()?;
        text_result_wtr.flush()?;

        if let Some(bb_wtr) = bb_wtr {
            bb_wtr.flush()?;
        }
        if let Some(fault_wtr) = fault_wtr {
            fault_wtr.flush()?;
        }

        Ok(())
    }

    pub fn run_random_bitflips(&self, input_id: usize, emulator: &mut Emulator, input: &InputFile,
                               accesses_per_bb: &BBRamReadsList,
                               mmio_reads: Vec<Access>,
                               target_regions: &Vec<MemoryMap>,
                               random_config: &RadsimRandomConfig, skip_goal: u32,
                               result_wtr: &mut Writer<std::fs::File>, fault_wtr: &mut Option<Writer<std::fs::File>>,
                               seed: u64)
        -> Result<()>
    {
        let faults_range_start = random_config.fault_range_start; // 51;
        let faults_range_end = random_config.fault_range_end; // 52;
        let fault_runs = random_config.fault_runs; // 1000

        let faults_range = faults_range_start..faults_range_end;
        let do_dry_run = false;
        let skip_runs_with_faulty_pre_run = false;

        let rng = fastrand::Rng::with_seed(seed);

        self.radsim_emu_data.borrow_mut().set_bb_trace(
            accesses_per_bb.iter().map(|(bb, _)| *bb).collect::<Vec<Address>>()
        );
        self.radsim_emu_data.borrow_mut().set_mmio_read_trace(mmio_reads);
        self.radsim_emu_data.borrow_mut().set_mmio_reads_hooked(true);

        self.radsim_emu_data.borrow_mut().restore_root_snapshot(emulator)?;
        // qemu_rs::force_flush_tb_code();

        let starting_offset = self.get_starting_offset(skip_goal, accesses_per_bb)?;
        let root_input = input;

        // Advance until starting offset and make a snapshot
        self.radsim_emu_data.borrow_mut().set_do_early_exit_on_desync(true);
        self.radsim_emu_data.borrow_mut().set_do_checkpoint_snapshots(true);
        self.radsim_emu_data.borrow_mut().skip_to_bb_index(starting_offset);
        let int_expected_run_result = emulator
            .run(root_input.clone(), RunMode::Leaf)
            .context("run emulator")?;
        assert_eq!(int_expected_run_result.stop_reason, StopReason::Script);
        assert!(self.radsim_emu_data.borrow().found_bb_desync.is_none(),
                "Unexpected early bb de-sync: {:?}", self.radsim_emu_data.borrow().found_bb_desync);
        assert!(self.radsim_emu_data.borrow().found_mmio_read_desync.is_none(),
                "Unexpected early mmio read de-sync: {:?}", self.radsim_emu_data.borrow().found_mmio_read_desync);
        assert!(self.radsim_emu_data.borrow().found_mmio_write_desync.is_none(),
                "Unexpected early mmio write de-sync: {:?}", self.radsim_emu_data.borrow().found_mmio_write_desync);


        let root_input = int_expected_run_result.hardware.input;

        self.radsim_emu_data.borrow_mut().set_do_checkpoint_snapshots(false);
        self.radsim_emu_data.borrow_mut().run_and_check_desync();
        let expected_run_result = emulator
            .run(root_input.clone(), RunMode::Leaf)
            .context("run emulator")?;
        if skip_runs_with_faulty_pre_run {
            if expected_run_result.stop_reason == StopReason::Script {
                log::warn!("Skipping run because of faulty pre-run");
                return Ok(());
            }
        } else {
            assert_ne!(expected_run_result.stop_reason, StopReason::Script, "de-sync: {:?}", self.radsim_emu_data.borrow().found_bb_desync);
        }

        log::info!("Expected stop reason: {:?}", expected_run_result.stop_reason);

        self.radsim_emu_data.borrow_mut().restore_snapshot(emulator)?;
        self.radsim_emu_data.borrow_mut().set_do_early_exit_on_desync(false);

        // TODO:
        // Variable tracking

        for num_faults in faults_range {
            log::info!("num_faults={}", num_faults);
            let mut results = RadsimRandomResultRow::new(
                input_id, num_faults, fault_runs, &expected_run_result.stop_reason);
            let now = Instant::now();

            for i in 0..fault_runs { // 40..41
                let mut input = root_input.clone();
                // Let's pick the specific indexes at which we want to inject a fault
                let mut fault_indexes = std::iter::repeat_with(
                    || rng.usize(starting_offset..accesses_per_bb.len()))
                    .take(num_faults as usize).collect::<Vec<usize>>();
                fault_indexes.sort();

                log::trace!("Fault indexes: {:?}", fault_indexes);
                let mut fault_manager = FaultManager::new(seed + (num_faults as u64 * 100000) + i as u64, target_regions.clone());
                fault_manager.pre_determine_faults(num_faults)?;

                // Before doing any execution, we have to pre-determine all bitflips, because we need
                // to copy the original values to restore then, if we first execute them partially,
                // we might restore a changed values

                // The first step does not contain any bitflips, so it must not de-sync
                input = self.advance_emu_checked_enforced(input, fault_indexes[0], emulator)?;
                if !do_dry_run && fault_manager.inject_next_pre_fault()? {
                    qemu_rs::force_flush_tb_code();
                }

                let mut last_bb_trace_fault_idx: usize = 0;
                let mut early_stop_reason = None;
                for bb_trace_fault_idx in &fault_indexes[1..] {
                    last_bb_trace_fault_idx = *bb_trace_fault_idx;

                    let result = self.advance_emu_unchecked_unenforced(input, *bb_trace_fault_idx, emulator)?;
                    input = result.hardware.input;

                    if result.stop_reason != StopReason::Script {
                        log::trace!("Found broken run!");
                        early_stop_reason = Some(result.stop_reason);
                        break;
                    }

                    if !do_dry_run && fault_manager.inject_next_pre_fault()? {
                        qemu_rs::force_flush_tb_code();
                    }
                }

                let (stop_reason, was_expected) = if let Some(early_stop_reason) = early_stop_reason {
                    (early_stop_reason, false)
                } else {
                    let result = emulator
                        .run(input, RunMode::Leaf)
                        .context("run emulator")?;

                    if result.stop_reason == expected_run_result.stop_reason {
                        (result.stop_reason , self.radsim_emu_data.borrow_mut().found_bb_desync.is_none())
                    } else {
                        (result.stop_reason, false)
                    }
                };

                if was_expected {
                    results.success_runs += 1;
                } else {
                    results.fault_runs += 1;

                    // Also record fault runs if the .csv writes has been set
                    if let Some(fault_wtr) = fault_wtr {
                        let single_run_result = RadsimRandomSingleRunResult::new(
                            input_id, num_faults, i, &expected_run_result.stop_reason, &stop_reason, was_expected,
                            last_bb_trace_fault_idx as u32, &fault_manager.faults,
                            self.radsim_emu_data.borrow().found_bb_desync.clone()
                        );

                        fault_wtr.serialize(single_run_result)?;
                    }
                }

                results.add_stop_reason(stop_reason, self.radsim_emu_data.borrow().found_bb_desync.is_some());

                self.radsim_emu_data.borrow_mut().restore_snapshot(emulator)?;
                fault_manager.revert_faults()?;
                qemu_rs::force_flush_tb_code();
            }

            result_wtr.serialize(&results)?;
            result_wtr.flush()?;

            if let Some(fault_wtr) = fault_wtr {
                fault_wtr.flush()?;
            }

            log::info!("Run: {} faults, reliability: {:?}, time: {:.2?}",
                num_faults, results.success_runs, now.elapsed());
        }

        Ok(())
    }
}

#[derive(Clone)]
pub struct Fault {
    pub pc: Option<Address>,
    pub addr: Address,
    pub is_text: bool,
    pub fault_val: u8,
    pub pre_snapshot_val: u8,
    pub curr_val: u8
}

#[derive(Clone)]
pub struct PreFault {
    pub addr: Address,
    pub bit_idx: u8,
    pub is_text: bool,
    pub pre_snapshot_val: u8,
}

impl Fault {
    pub fn apply_fault(&self) -> Result<()> {
        qcontrol_mut().write::<u8, 1>(self.addr, self.fault_val)
    }

    pub fn clear_fault(&self) -> Result<()> {
        log::trace!("Reverting {:x} -> {:x} @ 0x{:x}", self.fault_val, self.pre_snapshot_val, self.addr);
        qcontrol_mut().write::<u8, 1>(self.addr, self.pre_snapshot_val)
    }
}

struct FaultManager {
    target_regions: Vec<MemoryMap>,
    pre_faults: VecDeque<PreFault>,
    faults: Vec<Fault>,
    rng: fastrand::Rng
}

impl FaultManager {
    pub fn new(seed: u64, target_regions: Vec<MemoryMap>) -> Self {
        FaultManager { target_regions, pre_faults: VecDeque::new(), faults: Vec::new(), rng: fastrand::Rng::with_seed(seed) }
    }

    fn fault_idx_to_addr(&self, fault_idx: u32) -> (bool, Address)
    {
        let mut accumulated_size = 0;
        // Find the indexes correct base address
        for region in &self.target_regions {
            if fault_idx < accumulated_size + region.region.size {
                // Compute the address within the selected map
                let is_text = region.name.as_ref().is_some_and(|t| t == "text");
                let address = region.region.address + (fault_idx - accumulated_size);
                return (is_text, address);

            }
            accumulated_size += region.region.size;
        }

        unreachable!("Cannot resolve index to memory region")
    }

    pub fn pre_determine_faults(&mut self, num_faults: u32) -> Result<()>
    {
        let total_size: u32 = self.target_regions.iter().map(|map| map.region.size).sum::<u32>();

        for _ in 0..num_faults {
            let fault_idx = self.rng.u32(..total_size);
            let bit_idx = self.rng.u8(..8);

            let (is_text, fault_addr) = self.fault_idx_to_addr(fault_idx);
            let orig_val = qcontrol_mut().read::<u8, 1>(fault_addr)?;

            let pre_fault = PreFault {
                addr: fault_addr,
                bit_idx,
                is_text,
                pre_snapshot_val: orig_val
            };

            log::trace!("Pre-Determining {} @ 0x{:x}", pre_fault.pre_snapshot_val, pre_fault.addr);

            self.pre_faults.push_back(pre_fault);
        }

        Ok(())
    }

    pub fn inject_next_pre_fault(&mut self) -> Result<bool>
    {
        let pre_fault = self.pre_faults.pop_front().context("missing fault for inject")?;

        let curr_val = qcontrol().read::<u8, 1>(pre_fault.addr)?;

        let fault = Fault {
            pc: None,
            addr: pre_fault.addr,
            is_text: pre_fault.is_text,
            fault_val: curr_val ^ (1 << pre_fault.bit_idx),
            pre_snapshot_val: pre_fault.pre_snapshot_val,
            curr_val
        };

        fault.apply_fault()?;

        log::trace!("Flipping {:x} -> {:x} @ 0x{:x}", fault.curr_val, fault.fault_val, fault.addr);

        let is_text = fault.is_text;
        self.faults.push(fault);

        Ok(is_text)
    }

    pub fn revert_faults(&mut self) -> Result<()>
    {
        log::trace!("Reverting {} faults", self.faults.len());

        for fault in (&self.faults).iter().rev() {
            fault.clear_fault()?;
        }

        self.faults.clear();

        Ok(())
    }
}



struct ExhaustiveFaultManager {
    accesses: Vec<Access>,
    access_index: usize,
    bit_index: usize,
}

impl ExhaustiveFaultManager {
    pub fn new(accesses: Vec<Access>) -> Self {
        Self { accesses, access_index: 0, bit_index: 0 }
    }
}

impl Iterator for ExhaustiveFaultManager {
    type Item = Fault;

    fn next(&mut self) -> Option<Self::Item> {
        if self.access_index >= self.accesses.len() {
            return None; // No more accesses to process
        }

        let current_access = &self.accesses[self.access_index];

        // This is the offset within in a single access, an access can have 1, 2 or 4 bytes
        let addr_offset = (self.bit_index as USize / 8) as u8;
        // This is the offset within a single byte
        let bit_offset = (self.bit_index as USize % 8) as u8;

        log::trace!("Next bitflip, acc_sz={} acc_idx={}, bit_idx={}, addr_off={}, bit_off={}",
            current_access.size, self.access_index, self.bit_index, addr_offset, bit_offset);

        let orig_val: u8 = ((current_access.value >> (addr_offset * 8)) & 0xff) as u8;

        let fault = Fault {
            pc: Some(current_access.pc),
            addr: current_access.address + addr_offset as USize,
            is_text: current_access.target == AccessTarget::Rom, // TODO radsim: change to proper "Text"
            fault_val: orig_val ^ (1 << bit_offset),
            curr_val: orig_val,
            pre_snapshot_val: orig_val
        };

        // Move to the next bit
        self.bit_index += 1;

        // If we've processed all bits for the current access, move to the next access
        if self.bit_index >= (current_access.size as usize) * 8 {
            self.bit_index = 0;
            self.access_index += 1;
        }

        Some(fault)
    }
}

