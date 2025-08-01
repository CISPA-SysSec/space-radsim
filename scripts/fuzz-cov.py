#!/usr/bin/env python3

import argparse
import glob
import os
import threading

from fuzz_common import *
from fuzz import do_run_cov


def main():
    parser = argparse.ArgumentParser(description='run coverage collection')
    parser.add_argument('corpus', nargs='+', help='corpus path')
    parser.add_argument('--include-filter', nargs='+')
    parser.add_argument('--recovery', action='store_true')
    parser.add_argument('--trace', action='store_true')
    parser.add_argument('--log', action='store_true')
    args = parser.parse_args()

    # collect coverage runs
    list = []
    for corpus in args.corpus:
        collect_jobs(corpus, args.include_filter, args.recovery, list)
    max = len(list)

    # start thread per core of host
    threads = []
    for num in range(cpu_cores()):
        if not args.recovery:
            target = run_cov_thread
        else:
            target = run_cov_thread_recovery
        t = threading.Thread(target=target, args=(
            list, args.trace, args.log, max))
        t.start()
        threads.append(t)

    for t in threads:
        t.join()


def run_cov_thread(list, trace, log, max):
    while len(list) > 0:
        (archive, target) = list.pop(0)

        eprint('run', max - len(list), '/', max, ':', archive)

        corpus = archive.replace('.corpus.tar.zst', '')

        do_run_cov(archive, None, target, corpus, trace, log)


def run_cov_thread_recovery(list, trace, log, max):
    while len(list) > 0:
        args = list.pop(0)

        eprint('run', max - len(list), '/', max, ':', args)

        (corpus_base, target, fuzzer, models, fuzzware, run_id, duration) = args
        corpus, hoedur = init_hoedur(
            corpus_base, target, fuzzer, models, fuzzware, duration, run_id, overwrite=True)

        do_run_cov(None, hoedur, target, corpus, trace, log)


def collect_jobs(corpus, include_filter, recovery, list):
    for archive in glob.glob('{}/*.corpus.tar.zst'.format(corpus)):
        parts = parse_parts(archive, include_filter)
        if parts:
            (target, fuzzer, run_id, duration, modes) = parts
        else:
            continue

        if not recovery:
            list.append((archive, target))
        else:
            models = False
            fuzzware = False

            for mode in modes:
                if mode == 'models':
                    models = True
                elif mode == 'fuzzware':
                    fuzzware = True
                else:
                    eprint(f'unknown mode: {mode}')
                    assert False

            list.append((corpus, target, fuzzer, models,
                         fuzzware, run_id, duration))


if __name__ == '__main__':
    main()
