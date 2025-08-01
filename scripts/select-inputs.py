#!/usr/bin/env python3

import csv
import functools
import io
import math
import pickle
import random
from argparse import ArgumentParser
from pathlib import Path
from tarfile import TarFile, TarInfo

import zstandard as zstd
from elftools.elf import elffile
from elftools.elf.sections import Symbol
from tqdm import tqdm


@functools.cache
def args():
    parser = ArgumentParser()
    parser.add_argument("root", type=Path, help="SAT_... dir")
    parser.add_argument("--max-inputs", "-n", type=int, default=100, help="Max inputs to generate")
    parser.add_argument("--check-sym", "-s", type=str, default="main", help="Name of a symbol that must appear in traces")

    parser.add_argument("--cache", "-c", action="store_true", default=False, help="Cache intermediate results")
    parser.add_argument("--clear-cache", "-C", action="store_true", default=False, help="Clear cache")

    parser.add_argument("--hash-size", "-m", type=int, default=30_000, help="Hash size")
    parser.add_argument("--hash-bits", "-k", type=int, default=3, help="Hash bits per value")

    return parser.parse_args()


# def bloom(data, m=1024, k=3):
#     field = 0
#     rnd = random.Random()
#     for i in data:
#         rnd.seed(i)
#         for _ in range(k):
#             field |= 1 << rnd.randrange(m)
#     return field

def bloom(data, m=1024, k=3):
    field = bytearray(math.ceil(m / 8))
    rnd = random.Random()
    for i in data:
        rnd.seed(i)
        for _ in range(k):
            r = rnd.randrange(m)
            field[r // 8] |= 1 << (r % 8)
    return int.from_bytes(field, 'big')


@functools.cache
def get_sym_addr(corpus: Path, sym: str):
    DCTX = zstd.ZstdDecompressor(max_window_size=2 ** 31)
    with (zstd.open(corpus, mode='rb', dctx=DCTX) as zfh,
          io.BytesIO(zfh.read()) as rd):
        tar = TarFile(fileobj=rd)
        for file in tar.getmembers():  # type: TarInfo
            if file.name.startswith("config/file-storage/") and file.name.endswith(".elf"):
                elf_file = elffile.ELFFile(tar.extractfile(file))
                main_sym, = elf_file.get_section_by_name(".symtab").get_symbol_by_name(sym)  # type: Symbol
                return main_sym.entry.st_value & ~3


def read_cov(cov: Path):
    cache = cov.with_name(cov.name + "-cache.pcl")
    if cache.exists():
        if args().clear_cache:
            cache.unlink()
        else:
            with cache.open("rb") as f:
                return pickle.load(f)

    bbs = {}
    DCTX = zstd.ZstdDecompressor(max_window_size=2 ** 31)
    with (zstd.open(cov, mode='rb', dctx=DCTX) as zfh,
          io.BytesIO(zfh.read()) as rd):
        tar = TarFile(fileobj=rd)
        for file in tqdm(tar.getmembers(), desc="Reading", leave=False):  # type: TarInfo
            if file.name.startswith("coverage/input-"):
                iid = int(file.name.split("input-")[-1].split(".")[0])
                bbs[iid] = set()
                with (tar.extractfile(file) as f,
                      io.TextIOWrapper(f) as f):
                    for line in f:
                        bbs[iid].add(int(line, 16))

    if args().cache:
        with cache.open("wb") as f:
            pickle.dump(bbs, f)

    return bbs


def cov_to_bloom(cov: Path, corpus: Path):
    cache = cov.with_name(cov.name + "-iid_cov.pcl")
    if cache.exists():
        if args().clear_cache:
            cache.unlink()
        else:
            with cache.open("rb") as f:
                return pickle.load(f)

    main_adr = get_sym_addr(corpus, args().check_sym)
    print(f"main: {main_adr:#x}")

    iid_cov = {}
    for iid, bbs in tqdm(read_cov(cov).items(), desc="Calculating"):
        for x in range(main_adr, main_adr + 40):
            if x in bbs:
                break
        else:
            print("main not found in input", iid)
            continue

        field = bloom(bbs, m=args().hash_size, k=args().hash_bits)
        iid_cov[field] = iid

    if args().cache:
        with cache.open("wb") as f:
            pickle.dump(iid_cov, f)

    return iid_cov


def main():
    cmp_root = Path(args().root)
    input_cov = cmp_root.joinpath("aggregate/_bb/details")
    assert input_cov.is_dir(), f"{input_cov} not found"

    cov_files = list(input_cov.glob("TARGET-*-aggregate.coverage.tar.zst"))
    assert len(cov_files) == 1
    iid_cov = cov_to_bloom(cov_files[0], cmp_root.joinpath("aggregate/aggregate.corpus.tar.zst"))

    output = cmp_root.joinpath("best-inputs.csv")
    output_txt = cmp_root.joinpath("best-inputs.txt")

    f_txt = output_txt.open("w")
    with output.open("w") as f:
        wr = csv.writer(f)
        wr.writerow(["new cov bits", "input_id"])

        mask = 0
        for _ in range(args().max_inputs):
            field, n = max(((field, (field & ~mask).bit_count()) for field in iid_cov), key=lambda x: x[1])
            if n == 0:
                break
            mask |= field

            wr.writerow([n, iid_cov[field]])
            f_txt.write(str(iid_cov[field])+"\n")
            # print(f"{n:4}", iid_run_cov[field])

    print("Inputs written to", output)
    print("Bitmap level:", mask.bit_count() / args().hash_size)


if __name__ == '__main__':
    args()
    main()
