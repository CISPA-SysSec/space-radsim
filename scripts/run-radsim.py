#!/usr/bin/python3 -u

import argparse
import os
import re
import subprocess
import logging
from pathlib import Path
import tarfile
import zstandard
import random
import time
import csv
import shutil

from fuzz_common import *

# Let's leave some cores for utility stuff
MAX_PROCS = 50
AGGREGATE_CORPUS_NAME = "aggregate.corpus.tar.zst"
AGGREGATE_TRACE_NAME = "aggregate.trace.bin.zst"

TARGET_BINARY_NAME = {
    "oresat": "app_control.elf",
    "acubesat": "OBC_SOFTWARE.elf"
}

TARGET_SKIP_GOAL = {
    "oresat": "main",
    "acubesat": "vTaskStartScheduler"
}

log = logging.getLogger(__name__)
log.setLevel(logging.INFO)
corpus_file_pattern = r"^TARGET-(?P<target>\S+)-FUZZER-(?P<fuzzer>\w+)-RUN-(?P<run>\d+)-DURATION-(?P<duration>\w+)-MODE-(?P<mode>\w+).corpus.tar.zst"
corpus_file_regex = re.compile(corpus_file_pattern)

def main():
    parser = argparse.ArgumentParser(description='run radsim for an existing fuzzing run')
    subparsers = parser.add_subparsers(help='sub-command help')

    parser_traces = subparsers.add_parser('gen-traces', help='a help')
    parser_traces.add_argument("--campaign-id")
    parser_traces.add_argument("--target", default="")
    parser_traces.add_argument("--flavors", default="all", help="example: plain, cfi")
    parser_traces.add_argument("--aggregate-only", action='store_true')
    parser_traces.add_argument("--single-traces", action='store_true')
    parser_traces.set_defaults(func=run_gen_traces)

    parser_cross_traces = subparsers.add_parser('gen-cross-traces', help='a help')
    parser_cross_traces.add_argument("--campaign-id")
    parser_cross_traces.add_argument("--target", default="")
    parser_cross_traces.add_argument("--flavors", default="all", help="example: plain, cfi")
    parser_cross_traces.add_argument("--cross-flavors", help="example: plain,cfi")
    parser_cross_traces.add_argument("--check-errors-only", action='store_true')
    parser_cross_traces.set_defaults(func=run_gen_cross_traces)

    parser_aggregate = subparsers.add_parser('agg-runs', help='Aggregate and de-duplicate the corpora of multiple runs into a single run')
    parser_aggregate.add_argument("--campaign-id")
    parser_aggregate.add_argument("--target", default="")
    parser_aggregate.add_argument("--flavors", default="all", help="example: plain, cfi")
    parser_aggregate.set_defaults(func=run_aggregate)

    parser_fuzz_flavor = subparsers.add_parser('fuzz-flavor', help='Calls a sequence of fuzz-local.py instances for each flavor')
    parser_fuzz_flavor.add_argument('--runs', type=int, default=8)
    parser_fuzz_flavor.add_argument('--duration', default='24h')
    parser_fuzz_flavor.add_argument('--import-corpus', default="")
    parser_fuzz_flavor.add_argument("--campaign-id")
    parser_fuzz_flavor.add_argument("--target", default="")
    parser_fuzz_flavor.add_argument("--flavors", default="all", help="example: plain, cfi")
    parser_fuzz_flavor.set_defaults(func=run_fuzz_flavor)

    parser_random_bitflips = subparsers.add_parser('rand-bitflips', help='Calls a sequence of fuzz-local.py instances for each flavor')
    parser_random_bitflips.add_argument("--flavors", default="all", help="example: plain, cfi")
    parser_random_bitflips.add_argument("--target")
    parser_random_bitflips.add_argument("--campaign-id")
    parser_random_bitflips.add_argument("--rad-seed", default="0")
    parser_random_bitflips.add_argument("--fault-range", default="0-100")
    parser_random_bitflips.add_argument("--aggregate-only", action='store_true')
    parser_random_bitflips.add_argument("--inputs-per-corpus", default="3")
    parser_random_bitflips.add_argument("--repetitions", default="1000")
    parser_random_bitflips.add_argument("--mem-regions", default="text,ram")
    parser_random_bitflips.add_argument("--cores", default="50")
    parser_random_bitflips.set_defaults(func=run_rand_bitflips)

    parser_exhaust_bitflips = subparsers.add_parser('exhaust-bitflips', help='Help')
    parser_exhaust_bitflips.add_argument("--flavors", default="all", help="example: plain, cfi")
    parser_exhaust_bitflips.add_argument("--target")
    parser_exhaust_bitflips.add_argument("--campaign-id")
    parser_exhaust_bitflips.add_argument("--aggregate-only", action='store_true')
    parser_exhaust_bitflips.add_argument("--use-targets-aggregate", action='store_true')
    parser_exhaust_bitflips.add_argument("--mem-regions", default="text,ram")
    parser_exhaust_bitflips.add_argument("--cores", default="50")
    parser_exhaust_bitflips.add_argument("--only-aggregate-existing", action='store_true')
    parser_exhaust_bitflips.add_argument("--single-traces", action='store_true')
    # parser_exhaust_bitflips.add_argument("--siskiprgoal action='store_true')
    parser_exhaust_bitflips.add_argument("--cross-flavor")
    parser_exhaust_bitflips.add_argument("--dry-run", action='store_true')
    parser_exhaust_bitflips.add_argument("--inputs-list")
    parser_exhaust_bitflips.add_argument("--track-bb-results", action='store_true')
    parser_exhaust_bitflips.add_argument("--delay-inject", action='store_true')
    parser_exhaust_bitflips.set_defaults(func=run_exhaust_bitflips)

    parser_cov = subparsers.add_parser('cov', help='Calculate fuzzing run coverage')
    parser_cov.add_argument("--flavors", default="all", help="example: plain, cfi")
    parser_cov.add_argument("--target")
    parser_cov.add_argument("--campaign-id")
    parser_cov.add_argument("--with-crashes", action='store_true')
    parser_cov.add_argument("--aggregate-only", action='store_true')
    parser_cov.add_argument("--push-to-targets", action='store_true')
    parser_cov.set_defaults(func=run_cov)

    parser_cov_analysis = subparsers.add_parser('cov-analysis', help='Calculate fuzzing run coverage')
    parser_cov_analysis.add_argument("--flavors", default="all", help="example: plain, cfi")
    parser_cov_analysis.add_argument("--target")
    parser_cov_analysis.add_argument("--campaign-id")
    parser_cov_analysis.set_defaults(func=run_cov_analysis)

    parser_push_agg = subparsers.add_parser('push-agg', help='Calculate fuzzing run coverage')
    parser_push_agg.add_argument("--flavors", default="all", help="example: plain, cfi")
    parser_push_agg.add_argument("--target")
    parser_push_agg.add_argument("--campaign-id")
    parser_push_agg.add_argument("--push-fuzz", action='store_true')
    parser_push_agg.add_argument("--push-exhaust", action='store_true')
    parser_push_agg.add_argument("--cross-flavor")
    parser_push_agg.set_defaults(func=run_push_agg)

    parser_pull_agg = subparsers.add_parser('pull-agg')
    parser_pull_agg.add_argument("--flavors", default="all", help="example: plain, cfi")
    parser_pull_agg.add_argument("--target")
    parser_pull_agg.add_argument("--campaign-id")
    parser_pull_agg.set_defaults(func=run_pull_agg)

#     parser_push_files = subparsers.add_parser('push-files')
#     parser_push_files.add_argument("--flavors", default="all", help="example: plain, cfi")
#     parser_push_files.add_argument("--target")
#     parser_push_files.add_argument("--campaign-id")
#     parser_push_files.add_argument("--cross-flavor")
#     parser_push_files.add_argument("--compress-only", action='store_true')
#     parser_push_files.set_defaults(func=run_push_files)

    args = parser.parse_args()
    args.func(args)

def run_gen_traces(args):
    env = dict(os.environ)
    sat_targets = f"{env['HOME']}/satellites-targets/"

    for (flavor, corpus_dir) in iter_corpus_dirs(sat_targets, args.target, args.flavors, args.campaign_id):
        run_traces(corpus_dir, args.aggregate_only, args.single_traces)

def run_gen_cross_traces(args):
    env = dict(os.environ)
    sat_targets = f"{env['HOME']}/satellites-targets/"
    cross_flavors = args.cross_flavors.split(',')
    hoedur_env = compile_hoedur_arm()

    for (flavor, corpus_dir) in iter_corpus_dirs(sat_targets, args.target, args.flavors, args.campaign_id):
        aggregate_dir = os.path.join(corpus_dir, "aggregate")

        if not os.path.isdir(aggregate_dir):
            print(f"No aggregate dir for flavor {flavor}, expected path: {aggregate_dir}")
            exit(-20)

        aggregate_single_traces_dir = os.path.join(aggregate_dir, "traces")

        if not os.path.isdir(aggregate_single_traces_dir):
            print("You need to generate aggregate single file traces first")
            exit(-21)

        corpus_file_path = os.path.join(aggregate_dir, AGGREGATE_CORPUS_NAME)
        if not os.path.isfile(corpus_file_path):
            print("You need to create an aggregate corpus first")
            exit(-22)

        input_ids = get_input_ids_from_corpus(corpus_file_path, False)
        print(f"Total traces for {flavor}: {len(input_ids)}")

        for cross_flavor in cross_flavors:
            cross_flavor_trace_dir = os.path.join(aggregate_dir, f"traces-{cross_flavor}")
            cross_target_dir = os.path.join(sat_targets, "arm", f"{args.target}-flavor-{cross_flavor}")

            if not os.path.isdir(cross_flavor_trace_dir):
                os.mkdir(cross_flavor_trace_dir)

            cmds_data = []
            logfiles = []

            for input_id in input_ids:
                gen_cross_trace_cmd = [
                    "target/release/hoedur-arm",
                    "--debug",
                    "--trace",
                    "--trace-file", os.path.join(cross_flavor_trace_dir, get_aggregate_trace_filename(input_id)),
                    "--config", os.path.join(cross_target_dir, "config.yml"),
                    "radsim",
                    "--input-id", str(input_id),
                    "--rad-seed", "0",
                    "--single-trace",
                    corpus_file_path,
                    os.path.join(aggregate_single_traces_dir, get_aggregate_trace_filename(input_id)),
                    "cross-trace"
                ]

                logfile = os.path.join(cross_flavor_trace_dir, f"aggregate.trace-{input_id}.log.txt")
                logfiles.append(logfile)
                cmds_data.append((gen_cross_trace_cmd, None, logfile))

            if not args.check_errors_only:
                run_cmds_complex(cmds_data, hoedur_env)

            # Check errors
            err_count = 0
            for logfile in logfiles:
                with open(logfile, "r") as f:
                    logdata = f.read()

                for line in logdata.splitlines():
                    if "ERROR" in line:
                        err_count += 1

            print(f"{flavor} -> {cross_flavor} error count: {err_count}")

def get_aggregate_trace_filename(input_id):
    return f"aggregate.trace-{input_id}.bin.zst"

def get_aggregate_report_name(target):
    return f"TARGET-{target}-aggregate.report.bin.zst"

def proc_run_with_env(cmd, env, log=None, logfile=None, timeout=None):
    # log / logfile
    if log == False:
        stdout = subprocess.DEVNULL
        stderr = subprocess.DEVNULL
    elif log:
        if logfile is not None:
            log = logfile

        stdout = open(log, 'wb')
        stderr = subprocess.STDOUT
    else:
        stdout = None
        stderr = None

    # exec
    p = subprocess.Popen(cmd, stdout=stdout, stderr=stderr, env=env)

    # terminate after timeout
    try:
        return p.wait(timeout)
    except subprocess.TimeoutExpired:
        p.terminate()

    # try second terminate after graceperiod
    try:
        return p.wait(timeout=10 * 60)
    except subprocess.TimeoutExpired:
        p.terminate()

    # kill after another graceperiod
    try:
        return p.wait(timeout=10 * 60)
    except subprocess.TimeoutExpired as e:
        p.kill()
        eprint('ERROR: process', cmd[0], 'did not terminate')
        raise e

def run_aggregate(args):
    env = dict(os.environ)
    sat_targets = f"{env['HOME']}/satellites-targets/"
    hoedur_env = compile_hoedur_arm()

    for (flavor, corpus_dir) in iter_corpus_dirs(sat_targets, args.target, args.flavors, args.campaign_id):
        # Aggregate a single run
        corpus_files = list(map(lambda files_info: os.path.join(corpus_dir, files_info[0][0]), iter_corpus_dir(corpus_dir)))
        print(corpus_files)

        aggregate_dir = os.path.join(corpus_dir, "aggregate")
        if not os.path.isdir(aggregate_dir):
            os.mkdir(aggregate_dir)

        command = [
            "target/release/hoedur-arm",
            "--import-config", corpus_files[0],
            "--name", "aggregate", # AGGREGATE_CORPUS_NAME
            "--fuzzware",
            "--model-share", os.path.join(corpus_dir, f"model-share-{args.target}-flavor-{flavor}"),
            "fuzz",
            "--archive-dir", aggregate_dir,
            "--statistics",
        ]

        for corpus_file in corpus_files:
            command += ["--import-corpus", corpus_file]

        proc_run_with_env(command, hoedur_env, True, None, 6 * 3600)

def get_flavors(flavors, target, targets_path):
    args_flavors = flavors.split(',')

    if len(args_flavors) == 0:
        exit(-1)
    else:
        if args_flavors[0] == "all":
            flavors = []
            for p in Path(os.path.join(targets_path, "arm")).glob(f"{target}-*"):
                flavors.append(p.name.removeprefix(f"{target}-flavor-"))
        else:
            flavors = args_flavors

        print("Using flavors: ", flavors)

    return flavors

def get_flavored_target_name(target, flavor):
    return f"{target}-flavor-{flavor}"

def get_flavored_corpus_dir_name(target, flavor, id, add_hoedur_postifx):
    hoedur_postfix = "-hoedur" if add_hoedur_postifx else ""
    return f"SAT_{target}_FLAVORS_{id}_{flavor}{hoedur_postfix}"

def iter_corpus_dir(corpus_dir):
    for entry in os.listdir(corpus_dir):
        entrypath = os.path.join(corpus_dir, entry)

        if not os.path.isfile(entrypath):
            continue
        match = corpus_file_regex.match(entry)

        if not match:
            continue

        match_groups = match.groupdict()
        corpus_file = entry

        target_name = match_groups["target"]
        fuzzer = match_groups["fuzzer"]
        run_id = int(match_groups["run"])
        duration = match_groups["duration"]
        modes = match_groups["mode"]

        trace_file = f'TARGET-{target_name}-FUZZER-{fuzzer}-RUN-{run_id:02d}-DURATION-{duration}-MODE-{modes}.trace.tar.zst'

        yield (corpus_file, match_groups), (trace_file, os.path.isfile(os.path.join(corpus_dir, trace_file)))

def run_cmds_complex(cmds_data, hoedur_env, max_procs=MAX_PROCS):
    running_procs = []

    for cmd_data in cmds_data:
        (cmd, stdout, stderr) = cmd_data
        # While we have 12 or more processes running, wait for one to finish
        while len(running_procs) >= max_procs:
            for proc in running_procs:
                if proc.poll() is not None:
                    # Process has finished
                    running_procs.remove(proc)
                    break
            else:
                # No process has finished yet, wait a bit
                time.sleep(1)

        if isinstance(stdout, str):
            stdout = open(stdout, "w")

        if isinstance(stderr, str):
            stderr = open(stderr, "w")

        proc = subprocess.Popen(cmd, stdout=stdout, stderr=stderr, env=hoedur_env)
        running_procs.append(proc)

    # After starting all processes, wait for the remaining ones to finish
    for proc in running_procs:
        proc.wait()


def run_cmds(cmds, hoedur_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, max_procs=MAX_PROCS):
    cmds_data = [(cmd, stdout, stderr) for cmd in cmds]
    run_cmds_complex(cmds_data, hoedur_env, max_procs)

class Subjob:
    def __init__(self, job, subjob_index, cmd, stderr_logfile):
        self.job = job  # Reference to the Job object this subjob belongs to
        self.subjob_index = subjob_index  # Index of this subjob within its job
        self.cmd = cmd  # Command to execute
        self.process = None  # Will hold the Popen object once started
        self.output = None  # To store output data
        self.stderr_logfile = stderr_logfile

    def start(self, hoedur_env):
        print(f"Starting next job {self.job.input_id}-{self.subjob_index}")
        # Start the subprocess
        stderr_logfile = open(self.stderr_logfile, "w")
        self.process = subprocess.Popen(
            self.cmd, stdout=subprocess.DEVNULL, stderr=stderr_logfile, env=hoedur_env
        )

    def poll(self):
        # Check if the subprocess has terminated
        if self.process.poll() is not None:
            return True
        return False

class ExhaustBitflipsJob:
    def __init__(self, job_index, input_id):
        self.job_index = job_index  # Unique identifier for the job
        self.subjobs = []  # List of Subjob objects
        self.finished_subjobs = 0  # Counter for finished subjobs
        self.total_subjobs = 0
        self.input_id = input_id

        self.results_dir = None
        self.all_aggregate_results_paths = None
        self.ram_aggregate_results_paths = None
        self.txt_aggregate_results_paths = None
        self.bb_aggregate_results_paths = None

    def aggregate(self):
        print(f"Aggregating input {self.input_id}:")
        all_data = aggregate_csv_files(
            self.all_aggregate_results_paths,
            os.path.join(self.results_dir, f"radsim-exhaustive-aggregate-{str(self.input_id)}-agg-all-results.csv"),
            lambda x: int(x[0])
        )

        print("Verifying 'all' bitlfip data integrity")
        verify_exhaustive_bitflip_data_complete(all_data)

        ram_data = aggregate_csv_files(
            self.ram_aggregate_results_paths,
            os.path.join(self.results_dir, f"radsim-exhaustive-aggregate-{str(self.input_id)}-agg-ram-results.csv"),
            lambda x: int(x[0])
        )

        print("Verifying 'ram' bitlfip data integrity")
        verify_exhaustive_bitflip_data_complete(ram_data)

        txt_data = aggregate_csv_files(
            self.txt_aggregate_results_paths,
            os.path.join(self.results_dir, f"radsim-exhaustive-aggregate-{str(self.input_id)}-agg-txt-results.csv"),
            lambda x: int(x[0])
        )

        if len(self.bb_aggregate_results_paths) > 0:
            bb_data = aggregate_csv_files(
                self.bb_aggregate_results_paths,
                os.path.join(self.results_dir, f"radsim-exhaustive-aggregate-{str(self.input_id)}-agg-bb-results.csv"),
                None
            )

        print("Verifying 'all' bitlfip data integrity")
        verify_exhaustive_bitflip_data_complete(all_data)

    def add_subjob(self, subjob):
        self.subjobs.append(subjob)
        self.total_subjobs += 1

    def set_aggregate_filesnames(self, results_dir, all_aggregate_results_paths, ram_aggregate_results_paths,
                                 txt_aggregate_results_paths, bb_aggregate_results_paths):
        self.results_dir = results_dir
        self.all_aggregate_results_paths = all_aggregate_results_paths
        self.ram_aggregate_results_paths = ram_aggregate_results_paths
        self.txt_aggregate_results_paths = txt_aggregate_results_paths
        self.bb_aggregate_results_paths = bb_aggregate_results_paths

def run_complex_jobs(jobs, hoedur_env, max_concurrent_subjobs, only_aggregate=False):
    # Create a list of all subjobs from all jobs
    subjobs_to_start = []
    for job in jobs:
        subjobs_to_start.extend(job.subjobs)

    running_subjobs = []  # List to keep track of running subjobs

    print(f"Total subjobs queued: {len(subjobs_to_start)}")

    try:
        while subjobs_to_start or running_subjobs:
            # Start new subjobs if we have capacity
            while len(running_subjobs) < max_concurrent_subjobs and subjobs_to_start:
                subjob = subjobs_to_start.pop(0)
                if not only_aggregate:
                    subjob.start(hoedur_env)
                running_subjobs.append(subjob)

            # Check running subjobs for completion
            for subjob in running_subjobs[:]:  # Iterate over a copy to modify the list safely
                if only_aggregate or subjob.poll():
                    # Subjob has finished
                    # print(f"Finished subjob: {subjob.job.input_id}-{subjob.subjob_index}")
                    running_subjobs.remove(subjob)
                    job = subjob.job
                    job.finished_subjobs += 1

                    # Check if all subjobs of the job are finished
                    print(f"{job.input_id} {job.finished_subjobs}/{job.total_subjobs} done")
                    if job.finished_subjobs >= job.total_subjobs:
                        job.aggregate()  # Call the aggregate function

            # Sleep briefly to prevent high CPU usage during polling
        time.sleep(0.5)
    finally:
        # Ensure all subprocesses are terminated before exiting
        for subjob in running_subjobs:
            if not only_aggregate:
                subjob.process.terminate()
        print("All subprocesses have been terminated.")

def run_fuzz_flavor(args):
    # HOEDUR_TARGETS=$HOME/satellites-targets/ scripts/fuzz-local.py --runs 8 --duration 8h --log --name SAT_ORESAT_FLAVOR_1_PLAIN --targets oresat-flavor-plain

    env = dict(os.environ)
    sat_targets = f"{env['HOME']}/satellites-targets/"
    env['HOEDUR_TARGETS'] = sat_targets

    flavors = get_flavors(args.flavors, args.target, sat_targets)

    commands = []
    for flavor in flavors:
        command = [
            "scripts/fuzz-local.py",
            "--runs", f"{args.runs}",
            "--duration", args.duration,
            "--log",
            "--name", get_flavored_corpus_dir_name(args.target, flavor, args.campaign_id, False),
            "--targets", get_flavored_target_name(args.target, flavor)
        ]

        if args.import_corpus != "":
            command += ["--import-corpus", args.import_corpus]

        commands.append(command)

    print(commands)

    procs = [ subprocess.Popen(cmd, stdin=subprocess.DEVNULL, env=env) for cmd in commands ]

    for cmd in commands:
        print(f"Running {cmd}")

    # log.info("Joining fuzzers ...")
    for p in procs:
        p.wait()

def iter_corpus_dirs(targets_dir, target, flavors, campaign_id):
    flavors = get_flavors(flavors, target, targets_dir)
    for flavor in flavors:
        corpus_dir = get_flavored_corpus_dir_name(target, flavor, campaign_id, True)
        corpus_dir = os.path.join("corpus", corpus_dir)
        yield flavor, corpus_dir

def iter_target_aggregate_dir(target_dir, target, flavors, campaign_id):
    flavors = get_flavors(flavors, target, target_dir)
    for flavor in flavors:
        target_flavor_dir = get_flavored_target_name(target, flavor)
        target_flavor_campaign_dir = os.path.join(target_flavor_dir, f"campaign-{campaign_id}")
        yield flavor, target_flavor_campaign_dir

def get_input_ids_from_corpus(corpus_file_path, only_inputs=True):
    input_ids = []
    with open(corpus_file_path, 'rb') as compressed_file:
        dctx = zstandard.ZstdDecompressor()
        with dctx.stream_reader(compressed_file) as decompressed_stream:
            # Use 'r|' mode to read from a file-like object in streaming mode
            with tarfile.open(fileobj=decompressed_stream, mode='r|') as tar:
                for member in tar:
                    if member.name.startswith("input/"):
                        input_ids.append(int(member.name.removeprefix("input/input-")[:-4]))
                    elif (not only_inputs) and member.name.startswith("exit/"):
                        input_ids.append(int(member.name.removeprefix("exit/input-")[:-4]))
    return input_ids

def split_list(a, n):
    k, m = divmod(len(a), n)
    return (a[i*k+min(i, m):(i+1)*k+min(i+1, m)] for i in range(n))

def aggregate_csv_files(csv_files, aggregate_csv_file, sorting_key):
    data = []
    header = None

    for csv_file in csv_files:
        with open(csv_file, 'r', newline='') as csvfile:
            reader = csv.reader(csvfile)
            try:
                # Try to read the first line to check if the file is empty
                first_line = next(reader)
            except StopIteration:
                # Raise an error if the file is empty
                print(f"Skipping data from {csv_file} because it is empty")
                continue

            if header is None:
                header = first_line
            else:
                # Ensure the header matches across all files (optional)
                if first_line != header:
                    raise ValueError(f"Header mismatch in file '{csv_file}'.")

            # Append the remaining rows to the data list
            for row in reader:
                data.append(row)

    # Sort the data by the first and second columns
    if sorting_key:
        data.sort(key=sorting_key) # lambda x: (x[0], x[1])

    # Write the merged and sorted data to a new CSV file
    with open(aggregate_csv_file, 'w', newline='') as csvfile:
        writer = csv.writer(csvfile)
        # Write the header
        writer.writerow(header)
        # Write the data rows
        writer.writerows(data)

    return data

# Function to group missing indices into ranges
def find_missing_ranges(missing_indices):
    missing_ranges = []
    if not missing_indices:
        return missing_ranges
    start = end = missing_indices[0]
    for idx in missing_indices[1:]:
        if idx == end + 1:
            end = idx
        else:
            missing_ranges.append((start, end))
            start = end = idx
    missing_ranges.append((start, end))
    return missing_ranges

def verify_exhaustive_bitflip_data_complete(data):
    # Skip headers
    data = data[1:]

    bb_idx_col = [int(row[0]) for row in data]

    # Get the minimum and maximum index
    min_index = bb_idx_col[0]
    max_index = bb_idx_col[-1]

    # Generate the expected range of indices
    expected_indices = list(range(min_index, max_index + 1))

    # Find missing indices by set difference
    actual_indices_set = set(bb_idx_col)
    expected_indices_set = set(expected_indices)
    missing_indices = sorted(expected_indices_set - actual_indices_set)

    missing_ranges = find_missing_ranges(missing_indices)

    # Print the results
    if not missing_ranges:
        print("The index column is continuous.")
    else:
        print("Missing ranges:")
        for start, end in missing_ranges:
            if start == end:
                print(f"Missing index: {start}")
            else:
                print(f"Missing range: {start} to {end}")


def run_rand_bitflips(args):
    env = dict(os.environ)
    sat_targets = f"{env['HOME']}/satellites-targets/"
    hoedur_env = compile_hoedur_arm()

    aggregate_results_paths = []

    radsim_rand_cmds = []
    for (flavor, corpus_dir) in iter_corpus_dirs(sat_targets, args.target, args.flavors, args.campaign_id):
        flavor_elf = os.path.join(sat_targets, "arm", f"{args.target}-flavor-{flavor}", TARGET_BINARY_NAME[args.target])

        if args.aggregate_only:
            corpus_file_path = os.path.join(corpus_dir, "aggregate", AGGREGATE_CORPUS_NAME)
            trace_file_path = os.path.join(corpus_dir, "aggregate", AGGREGATE_TRACE_NAME)
            results_dir = os.path.join(corpus_dir, "aggregate" "random_bitflips")

            if not os.path.isdir(results_dir):
                os.mkdir(results_dir)

            if not os.path.isfile(trace_file_path):
                log.info(f"Skipping aggregate trace {trace_file_path} because it is missing")
                continue

            input_ids = sorted(get_input_ids_from_corpus(corpus_file_path))
            log.info(f"Processing {len(input_ids)} inputs from {corpus_file_path}")

            for input_id_range in split_list(input_ids, int(args.cores)):
                results_csv_path = os.path.join(results_dir, f"radsim-random-aggregate-{str(input_id_range[0])}-{str(input_id_range[1])}-results.csv")

                run_rand_bitflips_cmd = [
                    "target/release/hoedur-arm",
                    "--import-config", corpus_file_path,
                    "radsim",
                    "--skip-goal", TARGET_SKIP_GOAL[args.target],
                    "--elf-path", flavor_elf,
                    "--input-id-range-start", str(input_id_range[0]),
                    "--input-id-range-end", str(input_id_range[1]),
                    "--mem-regions", args.mem_regions,
                    "--rad-seed", args.rad_seed,
                    corpus_file_path,
                    trace_file_path,
                    "random-bitflips",
                    "--results-csv", results_csv_path,
                    "--fault-range-start", args.fault_range.split("-")[0],
                    "--fault-range-end", args.fault_range.split("-")[1],
                    "--fault-runs", args.repetitions,
                ]

                radsim_rand_cmds.append(run_rand_bitflips_cmd)
                aggregate_results_paths.append(results_csv_path)
        else:
            #  corpus/SAT_oresat_FLAVORS_1_plain-hoedur/TARGET-oresat-flavor-plain-FUZZER-hoedur-RUN-08-DURATION-8h-MODE-fuzzware.corpus.tar.zst
            #  corpus/SAT_oresat_FLAVORS_1_plain-hoedur/TARGET-oresat-flavor-plain-FUZZER-hoedur-RUN-08-DURATION-8h-MODE-fuzzware.trace.tar.zst
            for ((corpus_file, params), (trace_file, trace_exists)) in iter_corpus_dir(corpus_dir):
                if not trace_exists:
                    print(f"Skipping trace {trace_file} because it is missing")
                    continue

                corpus_file_path = os.path.join(corpus_dir, corpus_file)
                trace_file_path = os.path.join(corpus_dir, trace_file)

                input_ids = get_input_ids_from_corpus(corpus_file_path)
                print(len(input_ids), corpus_file)

                for _ in range(1):
                    select_input_ids = sorted(random.sample(input_ids, int(args.inputs_per_corpus)))
                    results_dir = os.path.join(corpus_dir, "random_bitflips")
                    if not os.path.isdir(results_dir):
                        os.mkdir(results_dir)

                    results_csv_path = os.path.join(results_dir, f"radsim-random-{int(params['run']):02d}-{'_'.join([str(i) for i in select_input_ids])}-results.csv")

                    run_rand_bitflips_cmd = [
                        "target/release/hoedur-arm",
                        "--import-config", corpus_file_path,
                        "radsim",
                        "--skip-goal", TARGET_SKIP_GOAL[args.target],
                        "--elf-path", flavor_elf,
                        "--input-id", ",".join([str(i) for i in select_input_ids]),
                        "--mem-regions", args.mem_regions,
                        "--rad-seed", args.rad_seed,
                        corpus_file_path,
                        trace_file_path,
                        "random-bitflips",
                        "--results-csv", results_csv_path,
                        "--fault-range-start", args.fault_range.split("-")[0],
                        "--fault-range-end", args.fault_range.split("-")[1],
                        "--fault-runs", args.repetitions,
                    ]

                    # print(" ".join(run_rand_bitflips_cmd))
                    radsim_rand_cmds.append(run_rand_bitflips_cmd)

    run_cmds(radsim_rand_cmds, hoedur_env)

    # Merge all ranges into a single document
    if args.aggregate_only:
        print("Aggregating results...")
        # final_csv_path = os.path.join(, 'radsim-random-aggregate-results.csv')
        # aggregate_csv_files(aggregate_results_paths, "ODO", lambda x: (x[0], x[1]))

        # data = []
        # header = None
        #
        # for aggregate_results_path in aggregate_results_paths:
        #     with open(aggregate_results_path, 'r', newline='') as csvfile:
        #         reader = csv.reader(csvfile)
        #         # Read the header from the first file
        #         if header is None:
        #             header = next(reader)
        #         else:
        #             # Skip the header in subsequent files
        #             next(reader)
        #         # Append the rows to the data list
        #         for row in reader:
        #             data.append(row)
        #
        # # Sort the data by the first and second columns
        # data.sort(key=lambda x: (x[0], x[1]))
        #
        # # Write the merged and sorted data to a new CSV file
        # with open('radsim-random-aggregate-results.csv', 'w', newline='') as csvfile:
        #     writer = csv.writer(csvfile)
        #     # Write the header
        #     writer.writerow(header)
        #     # Write the data rows
        #     writer.writerows(data)

def run_exhaust_bitflips(args):
    env = dict(os.environ)
    sat_targets = f"{env['HOME']}/satellites-targets/"
    hoedur_env = compile_hoedur_arm()

    for (flavor, corpus_dir) in iter_corpus_dirs(sat_targets, args.target, args.flavors, args.campaign_id):
        campaign_target_dir = os.path.join(sat_targets, "arm", f"{args.target}-flavor-{flavor}", f"campaign-{args.campaign_id}")

        if not os.path.isdir(campaign_target_dir):
            print("Please create a directory with the campaign binaries for persistence first")
            print("You can use the following command:")
            print(f"scripts/run-radsim.py push-agg --target {args.target} --campaign-id {args.campaign_id} --flavors {flavor} --push-fuzz")
            exit(0)

        if args.aggregate_only:
            corpus_file_path = os.path.join(corpus_dir, "aggregate", AGGREGATE_CORPUS_NAME)
            trace_file_path = os.path.join(corpus_dir, "aggregate", AGGREGATE_TRACE_NAME)

            if args.cross_flavor:
                results_dir = os.path.join(corpus_dir, "aggregate", f"exhaustive-bitflips-{args.cross_flavor}")
            else:
                results_dir = os.path.join(corpus_dir, "aggregate", f"exhaustive-bitflips")

            if not os.path.isdir(results_dir):
                os.mkdir(results_dir)

            if not args.single_traces and not os.path.isfile(trace_file_path):
                print(f"Skipping aggregate trace {trace_file_path} because it is missing")
                continue

            all_input_ids = sorted(get_input_ids_from_corpus(corpus_file_path, False))

            if args.inputs_list:
                with open(args.inputs_list, "r") as f:
                    inputs_ids_list = [int(iptid) for iptid in f.read().splitlines()]
                # Filter for existing
                inputs_ids_list = [ipt_id for ipt_id in inputs_ids_list if ipt_id in all_input_ids]
                input_ids = inputs_ids_list
                print(f"Processing {len(input_ids)} inputs from corpus")
                print(f"Input IDs: {input_ids}")
            else:
                input_ids = all_input_ids
                input_ids = input_ids[::-1]
                print(f"Processing {len(input_ids)} inputs from {corpus_file_path}")

            jobs = []
            job_index = 0
            for input_id in input_ids:
                print(f"Queuing input {input_id} ...")
                all_aggregate_results_paths = []
                ram_aggregate_results_paths = []
                txt_aggregate_results_paths = []
                bb_aggregate_results_paths = []

                subjob_index = 0
                job = ExhaustBitflipsJob(job_index, input_id)
                for chunk in range(int(args.cores)):
                    filename_prefix = f"radsim-exhaustive-aggregate-{str(input_id)}-{str(chunk)}-{args.cores}"
                    all_results_csv_path = os.path.join(results_dir, f"{filename_prefix}-all-results.csv")
                    ram_results_csv_path = os.path.join(results_dir, f"{filename_prefix}-ram-results.csv")
                    txt_results_csv_path = os.path.join(results_dir, f"{filename_prefix}-txt-results.csv")
                    bb_results_csv_path = os.path.join(results_dir, f"{filename_prefix}-bb-results.csv")
                    all_aggregate_results_paths.append(all_results_csv_path)
                    ram_aggregate_results_paths.append(ram_results_csv_path)
                    txt_aggregate_results_paths.append(txt_results_csv_path)
                    if args.track_bb_results:
                        bb_aggregate_results_paths.append(bb_results_csv_path)

                    run_exhaust_bitflips_cmd = [ "target/release/hoedur-arm" ]

                    if args.delay_inject:
                        run_exhaust_bitflips_cmd += ["--trace"]

                    if args.cross_flavor:
                        cross_target_dir = os.path.join(sat_targets, "arm", f"{args.target}-flavor-{args.cross_flavor}")
                        flavor_elf = os.path.join(cross_target_dir, TARGET_BINARY_NAME[args.target])
                        run_exhaust_bitflips_cmd += ["--config", os.path.join(cross_target_dir, "config.yml")]
                    else:
                        flavor_elf = os.path.join(campaign_target_dir, TARGET_BINARY_NAME[args.target])
                        run_exhaust_bitflips_cmd += ["--import-config", corpus_file_path]

                    run_exhaust_bitflips_cmd += [
                        "radsim",
                        "--skip-goal", TARGET_SKIP_GOAL[args.target],
                        "--elf-path", flavor_elf,
                        "--input-id", str(input_id),
                        "--mem-regions", args.mem_regions,
                        "--rad-seed", "0"
                    ]

                    if args.single_traces:
                        run_exhaust_bitflips_cmd += [
                            "--single-trace"
                        ]

                        if args.cross_flavor:
                            trace_file_path = os.path.join(corpus_dir, "aggregate", f"traces-{args.cross_flavor}",
                                                           get_aggregate_trace_filename(input_id))
                        else:
                            trace_file_path = os.path.join(corpus_dir, "aggregate", "traces",
                                                           get_aggregate_trace_filename(input_id))

                    run_exhaust_bitflips_cmd += [
                        corpus_file_path,
                        trace_file_path,
                        "exhaustive-bitflips",
                        "--all-results-csv", all_results_csv_path,
                        "--ram-results-csv", ram_results_csv_path,
                        "--txt-results-csv", txt_results_csv_path,
                        "--chunks", args.cores,
                        "--nth-chunk", str(chunk)
                    ]

                    if args.track_bb_results:
                        run_exhaust_bitflips_cmd += ["--bb-csv", bb_results_csv_path]

                    if args.dry_run:
                        run_exhaust_bitflips_cmd += ["--dry-run"]

                    if args.delay_inject:
                        run_exhaust_bitflips_cmd += ["--delay-inject"]


                    # print(" ".join(run_exhaust_bitflips_cmd))

                    logfile_stderr = os.path.join(results_dir, f"{filename_prefix}-log-stderr.txt")
                    subjob = Subjob(job, subjob_index, run_exhaust_bitflips_cmd, logfile_stderr)
                    job.add_subjob(subjob)
                    subjob_index += 1

                job.set_aggregate_filesnames(results_dir, all_aggregate_results_paths, ram_aggregate_results_paths,
                                             txt_aggregate_results_paths, bb_aggregate_results_paths)
                jobs.append(job)
                job_index += 1

            run_complex_jobs(jobs, hoedur_env, int(args.cores), args.only_aggregate_existing)
        else:
            log.error("Non aggregate runs not implemented yet for exhaustive bitflip campaigns")


def conv_bbs_to_ezcov(addrs):
    out = "EZCOV VERSION: 1\n"
    for addr in addrs:
        out += f"{hex(addr)}, 4, [ MAIN ]\n"
    return out

def run_cov(args):
    targets_env = dict(os.environ)
    hoedur_env = compile_hoedur_arm()
    sat_targets = f"{targets_env['HOME']}/satellites-targets/"

    for (flavor, corpus_dir) in iter_corpus_dirs(sat_targets, args.target, args.flavors, args.campaign_id):
        # CORPUS_DIR=corpus/SAT_ORESAT_SNAPSHOT-3-hoedur
        targets_env["HOEDUR_TARGETS"] = corpus_dir

        gen_cov_report_cmds = []
        if args.aggregate_only:
            corpus_file_path = os.path.join(corpus_dir, "aggregate", AGGREGATE_CORPUS_NAME)
            # The fuzz-coverage-list script expect the files to have this name: TARGET-target-*.report.bin.zst
            report_file_path = os.path.join(corpus_dir, "aggregate", get_aggregate_report_name(args.target))

            run_fuzz_cov_cmd = [
                "target/release/hoedur-arm",
                '--debug',
                '--trace',
                "--import-config", corpus_file_path,
                'run-cov',
                report_file_path,
                corpus_file_path
            ]

            print("Running:")
            print(" ".join(run_fuzz_cov_cmd))

            gen_cov_report_cmds.append(run_fuzz_cov_cmd)
            corpus_dir = os.path.join(corpus_dir, "aggregate")
        else:
            for ((corpus_file, params), (trace_file, trace_exists)) in iter_corpus_dir(corpus_dir):
                report_file = corpus_file.replace(".corpus.tar.zst", ".report.bin.zst")

                corpus_path = os.path.join(corpus_dir, corpus_file)
                report_path = os.path.join(corpus_dir, report_file)

                run_fuzz_cov_cmd = [
                    "target/release/hoedur-arm",
                    '--debug',
                    '--trace',
                    "--import-config", corpus_path,
                    'run-cov',
                    report_path,
                    corpus_path
                ]

                gen_cov_report_cmds.append(run_fuzz_cov_cmd)

        run_cmds(gen_cov_report_cmds, hoedur_env)

        # HOEDUR_TARGETS=$HOME/satellites-targets/ scripts/fuzz-coverage-list.py "$CORPUS_DIR" --no-basic-block-filter --targets oresat > /dev/null
        run_fuzz_cov_list_cmd = ["scripts/fuzz-coverage-list.py", corpus_dir, "--no-basic-block-filter", "--targets", args.target]
        
        if args.with_crashes:
            run_fuzz_cov_list_cmd.append("--no-valid-input-filter")

        print("Running:")
        print(" ".join(run_fuzz_cov_list_cmd))

        proc = subprocess.Popen(run_fuzz_cov_list_cmd, env=targets_env)
        proc.wait()

        # cat $CORPUS_DIR/_bb/summary/TARGET-*.txt | sort | uniq > cov-all.txt
        all_addrs = []
        for cov_file in Path(os.path.join(corpus_dir, "_bb", "summary")).glob("TARGET-*.txt"):
            with open(cov_file, "r") as f:
                all_addrs += [int(l, 16) for l in f.readlines()]

        all_addrs = sorted(list(set(all_addrs)))

        with open(os.path.join(corpus_dir, "cov-all.txt"), "w") as f:
            f.write("\n".join([hex(addr) for addr in all_addrs]))

        # ~/hod-scripts/conv_ezcov.py cov-all.txt cov-all.ezcov
        ezcov_str = conv_bbs_to_ezcov(all_addrs)
        with open(os.path.join(corpus_dir, "cov-all.ezcov"), "w") as f:
            f.write(ezcov_str)

        if args.push_to_targets:
            flavor_target_dir = os.path.join(sat_targets, "arm", f"{args.target}-flavor-{flavor}")
            campaign_dir = os.path.join(flavor_target_dir, f"campaign-{args.campaign_id}")

            if not os.path.isdir(campaign_dir):
                os.mkdir(campaign_dir)

            with open(os.path.join(campaign_dir, "cov-all.txt"), "w") as f:
                f.write("\n".join([hex(addr) for addr in all_addrs]))

            with open(os.path.join(campaign_dir, "cov-all.ezcov"), "w") as f:
                f.write(ezcov_str)


def run_cov_analysis(args):
    targets_env = dict(os.environ)
    sat_targets = f"{targets_env['HOME']}/satellites-targets/"

    flavors = get_flavors(args.flavors, args.target, sat_targets)
    for flavor in flavors:
        campaign_target_dir = os.path.join(sat_targets, "arm", f"{args.target}-flavor-{flavor}", f"campaign-{args.campaign_id}")

        if not os.path.isdir(campaign_target_dir):
            print("Please first push the results to the repo")
            exit(0)

        cov_file = os.path.join(campaign_target_dir, "cov-all.txt")
        valid_bbs_file = os.path.join(campaign_target_dir, "valid_bb_addrs.txt")

        with open(cov_file, "r") as f:
            cov = list(set([int(l, 16) for l in f.readlines()]))

        with open(valid_bbs_file, "r") as f:
            valid_bbs = list(set([int(l, 16) for l in f.readlines()]))

        total_in_scope = len(valid_bbs)
        in_scope_counter = 0
        out_scope_counter = 0
        for cov_addr in cov:
            if cov_addr in valid_bbs:
                in_scope_counter += 1
            else:
                out_scope_counter += 1


        for cov_addr in cov:
            if cov_addr in valid_bbs:
                valid_bbs.remove(cov_addr)

        print("")
        print(f"Flavor: {flavor}")
        print(f"Covered in scope/total in scope: {in_scope_counter}/{total_in_scope} ({in_scope_counter/total_in_scope})")
        print(f"Covered not in scope: {out_scope_counter}")
        print(f"Not covered in scope: {len(valid_bbs)} ({len(valid_bbs)/total_in_scope})")

def copy_file(filename, target_dir):
    shutil.copyfile(filename, os.path.join(target_dir, os.path.basename(filename)))

def run_push_agg(args):
    targets_env = dict(os.environ)
    sat_targets = f"{targets_env['HOME']}/satellites-targets/"

    # flavors = get_flavors(args.flavors, args.target, sat_targets)
    # for flavor in flavors:
    for (flavor, corpus_dir) in iter_corpus_dirs(sat_targets, args.target, args.flavors, args.campaign_id):
        flavor_target_dir = os.path.join(sat_targets, "arm", f"{args.target}-flavor-{flavor}")
        campaign_dir = os.path.join(flavor_target_dir, f"campaign-{args.campaign_id}")

        if not os.path.isdir(campaign_dir):
            os.mkdir(campaign_dir)

        aggregate_dir = os.path.join(corpus_dir, "aggregate")
        if not os.path.isdir(aggregate_dir):
            log.error("Could not find aggregate dir")
            exit(-3)

        if args.push_fuzz:
            agg_corpus_filename = os.path.join(aggregate_dir, AGGREGATE_CORPUS_NAME)
            # agg_trace_filename = os.path.join(aggregate_dir, AGGREGATE_TRACE_NAME)
            agg_report_filename = os.path.join(aggregate_dir, get_aggregate_report_name(args.target))
            cov_txt_filename = os.path.join(corpus_dir, "cov-all.txt")
            cov_ezcov_filename = os.path.join(corpus_dir, "cov-all.ezcov")
            best_inputs_csv = os.path.join(corpus_dir, "best-inputs.csv")
            best_inputs_txt = os.path.join(corpus_dir, "best-inputs.txt")

            copy_file(agg_corpus_filename, campaign_dir)

            for filepath in [agg_report_filename, cov_txt_filename, cov_txt_filename, best_inputs_csv, best_inputs_txt]:
                if os.path.isfile(filepath):
                    copy_file(filepath, campaign_dir)

            for elf_file in Path(flavor_target_dir).glob(f"*.elf"):
                copy_file(elf_file, campaign_dir)

            for yml_file in Path(flavor_target_dir).glob(f"*.yml"):
                copy_file(yml_file, campaign_dir)

            for bin_file in Path(flavor_target_dir).glob(f"*.bin"):
                copy_file(bin_file, campaign_dir)

        if args.push_exhaust:
            if args.cross_flavor:
                flavored_dirname = f"exhaustive-bitflips-{args.cross_flavor}"
            else:
                flavored_dirname = f"exhaustive-bitflips"

            exhaustive_bitflips_dir = os.path.join(campaign_dir, flavored_dirname)

            if not os.path.isdir(exhaustive_bitflips_dir):
                os.mkdir(exhaustive_bitflips_dir)

            compress_cmds = []
            for bitflips_campaign in Path(aggregate_dir).glob(flavored_dirname):
                for input_campaign_file in Path(bitflips_campaign).glob("radsim-exhaustive-aggregate-*-agg-*-results.csv"):
                    print(f"Compressing {input_campaign_file} ...")
                    compress_cmds.append(["zstd", "--compress", input_campaign_file])

            run_cmds(compress_cmds, targets_env, max_procs=12)

            for bitflips_campaign in Path(aggregate_dir).glob(flavored_dirname):
                for input_campaign_file in Path(bitflips_campaign).glob("radsim-exhaustive-aggregate-*-agg-*-results.csv.zst"):
                    print(input_campaign_file)
                    copy_file(input_campaign_file, exhaustive_bitflips_dir)

def run_pull_agg(args):
    targets_env = dict(os.environ)
    sat_targets = f"{targets_env['HOME']}/satellites-targets/"

    for (flavor, corpus_dir) in iter_corpus_dirs(sat_targets, args.target, args.flavors, args.campaign_id):
        flavor_target_dir = os.path.join(sat_targets, "arm", f"{args.target}-flavor-{flavor}")
        campaign_dir = os.path.join(flavor_target_dir, f"campaign-{args.campaign_id}")

        if os.path.isdir(corpus_dir):
            print(f"Cannot push to existing dir: {corpus_dir}")
            exit(-4)

        if not os.path.isdir(campaign_dir):
            print(f"Cannot find campaign dir to pull from: {campaign_dir}")

        if not os.path.isdir("corpus"):
            os.mkdir("corpus")

        os.mkdir(corpus_dir)
        aggregate_dir = os.path.join(corpus_dir, "aggregate")
        os.mkdir(aggregate_dir)

        agg_corpus_filename = os.path.join(campaign_dir, AGGREGATE_CORPUS_NAME)
        best_inputs_csv = os.path.join(campaign_dir, "best-inputs.csv")
        best_inputs_txt = os.path.join(campaign_dir, "best-inputs.txt")

        copy_file(agg_corpus_filename, aggregate_dir)

        for filepath in [best_inputs_csv, best_inputs_txt]:
            if os.path.isfile(fielpath):
                copy_file(filepath, corpus_dir)

        print("You should now run the trace-gen, with the following command: ")

        trace_gen_cmd = [
            "scripts/run-radsim.py",
            "gen-traces",
            "--corpus-dir", "corpus/SAT_oresat_FLAVORS_3_canary-hoedur/",
            "--aggregate-only"
        ]
        print(" ".join(trace_gen_cmd))

        decision = input("Should I run this for you (y/n)")
        if decision == "y":
            run_traces(corpus_dir, True, False)

def compile_hoedur_arm():
    compile_result = subprocess.call(['cargo', 'build', '--bin', 'hoedur-arm', '--release'])

    log.debug(f"Compiler result {compile_result}")
    if compile_result > 0:
        log.error("Failed to compile hoedur-arm, exiting...")
        exit(-1)

    # Fix the enviornemnt var because we need LD_LIBRARY_PATH
    env = dict(os.environ)
    env['LD_LIBRARY_PATH'] = f"{os.path.join(os.getcwd(), 'target/release')}"

    return env

def run_traces(corpus_dir, aggregate_only, single_traces):
    gen_traces_cmds = []

    if aggregate_only:
        aggregate_dir = os.path.join(corpus_dir, "aggregate")
        if not os.path.isdir(aggregate_dir):
            log.error("Could not find aggregate dir")
            exit(-1)
        corpus_file = os.path.join(aggregate_dir, AGGREGATE_CORPUS_NAME)

        if single_traces:
            trace_dir = os.path.join(aggregate_dir, "traces")
            if not os.path.isdir(trace_dir):
                os.mkdir(trace_dir)

            for input_id in get_input_ids_from_corpus(corpus_file, False):
                gen_traces_cmds.append(run_gen_trace(
                    corpus_file,
                    os.path.join(trace_dir, get_aggregate_trace_filename(input_id)),
                    input_id
                ))
        else:
            gen_traces_cmds.append(run_gen_trace(
                corpus_file,
                os.path.join(aggregate_dir, AGGREGATE_TRACE_NAME))
            )
    else:
        if single_traces:
            print("Single trace processing is only implemented for the aggregate corpus")

        for ((corpus_file, params), (trace_file, trace_exists)) in iter_corpus_dir(corpus_dir):
            corpus_file = os.path.join(corpus_dir, corpus_file)
            trace_file = os.path.join(corpus_dir, trace_file)

            gen_traces_cmds.append(run_gen_trace(corpus_file, trace_file))

    hoedur_env = compile_hoedur_arm()

    run_cmds(gen_traces_cmds, hoedur_env)
    log.info("Finished trace generation")

def run_gen_trace(corpus_file, trace_file, input_id=None):
    gen_traces_cmd = [
        "target/release/hoedur-arm",
        "--import-config", corpus_file,
        "--trace",
        "--trace-file", trace_file,
        "--debug",
        "run-corpus"
    ]

    if input_id is not None:
        gen_traces_cmd += ["--input-id", str(input_id)]

    gen_traces_cmd += [corpus_file]

    return gen_traces_cmd


if __name__ == '__main__':
    main()
