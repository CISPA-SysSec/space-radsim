# Collect coverage ground truth for a set of entry function names
#@author 
#@category _NEW_
#@keybinding 
#@menupath 
#@toolbar 
from os.path import join, isfile

from ghidra.program.model.block import SimpleBlockModel
from ghidra.util.task import TaskMonitor

from ghidra.program.model.symbol import FlowType

functionManager = currentProgram.getFunctionManager()
functionDB = currentProgram
blockModel = SimpleBlockModel(currentProgram)
listing = currentProgram.getListing()


def filter_block(block):
    block_start = block.getFirstStartAddress()
    first_ins = listing.getInstructionAt(block_start)
    prev_ins = first_ins.getPrevious()
    # ghidra starts a new basic block at each label
    # filter out these:
    # 1. basic blocks has a label
    # 2. only one incomming edge
    # 3. previous instruction is fall through (else functions with 1 refference would be removed)
    if (
        first_ins.getLabel()
        and block.getNumSources(TaskMonitor.DUMMY) == 1
        and prev_ins
        and prev_ins.getFlowType() == FlowType.FALL_THROUGH
    ):
        return None

    return block_start

def parse_flat_entry_fn_file(path):
    function_names = []
    with open(str(path), "r") as f:
        for line in f.readlines():
            line = line.strip()

            # Skip empty or comment lines
            if not line or line[:1] == "#":
                continue
            function_names.append(line)
    return function_names


def main():
    scope_directory = str(askDirectory("Flat scope directory", "Load"))

    entry_fn_name_path = join(scope_directory, "entry_fns.txt")
    excluded_fn_name_path = join(scope_directory, "excluded_fns.txt")

    if not isfile(entry_fn_name_path) or not isfile(excluded_fn_name_path):
        print("[ERROR] Entry and excluded function list not present in directory.")
        print("        Have you run export_target_scope_for_ghidra.py?")
        exit(1)

    function_names = parse_flat_entry_fn_file(entry_fn_name_path)
    print("Got {} entry function names: {} ...".format(len(function_names), function_names[:5]))

    excluded_function_names = set(parse_flat_entry_fn_file(excluded_fn_name_path))
    print("Got excluded function names: ", excluded_function_names)

    functions_todo = set()
    functions_covered = set()
    in_scope_block_addrs = set()
    in_scope_function_addrs = set()
    for function_name in function_names:
        if function_name in excluded_function_names:
            print("[WARNING] Excluding entry function due to explicit exclude")
            continue
        # Some symbols are there multiple times, for exmaple, CFI duplicates symbols

        syms = getSymbols(function_name, None)
        for sym in syms:
            if sym is None:
                print("Skipping non-existant function: {}".format(function_name))
                continue

            func_addr = sym.getAddress()
            func_obj = functionManager.getFunctionAt(func_addr)

            if func_obj is None:
                continue

            # FunctionManager#getCalledFunctions
            print("Found function: {}".format(str(func_obj)))

            functions_todo.add(func_obj)

    print("Initial number of functions: ", str(len(functions_todo)))
    while functions_todo:
        fn = functions_todo.pop()
        if fn in functions_covered:
            continue
        functions_covered.add(fn)
        in_scope_function_addrs.add(fn.getEntryPoint())

        called_fns = fn.getCalledFunctions(None)
        print("Called functions for", str(fn.getName()), str(called_fns))
        for called_fn in called_fns:
            called_fn_name = str(called_fn.getName())
            if called_fn_name not in excluded_function_names:
                print("Adding function: ", called_fn_name)
            else:
                print("Skipping excluded function: ", called_fn_name)
                continue

            functions_todo.add(called_fn)

    for fn in functions_covered:
        addresses = fn.getBody() # AddressSetView

        for block in blockModel.getCodeBlocksContaining(addresses, None):
            filtered_addr = filter_block(block)
            if filtered_addr is not None:
                in_scope_block_addrs.add(filtered_addr)

    print("Got {} in scope functions: {} ...".format(len(functions_covered), list(functions_covered)[:5]))

    print("Got {} in scope bb addrs: {} ...".format(len(in_scope_block_addrs), list(in_scope_block_addrs)[:5]))

    print("Number of bbs: {}".format(len(in_scope_block_addrs)))
    in_scope_bb_out_path = join(scope_directory, "valid_bb_addrs.txt")

    with open(str(in_scope_bb_out_path), "w") as f:
        for addr in in_scope_block_addrs:
            print >> f, "{:#x}".format(addr.getOffset())

    in_scope_funcs_out_path = join(scope_directory, "valid_func_addrs.txt")
    with open(str(in_scope_funcs_out_path), "w") as f:
        for addr in in_scope_function_addrs:
            print >> f, "{:#x}".format(addr.getOffset())

    # New code to count total number of basic blocks and save addresses
    all_block_addrs = set()
    for block in blockModel.getCodeBlocks(TaskMonitor.DUMMY):
        block_start = block.getFirstStartAddress()
        all_block_addrs.add(block_start)

    print("Total number of basic blocks in binary: {}".format(len(all_block_addrs)))

    all_bb_out_path = join(scope_directory, "all_bb_addrs.txt")
    with open(str(all_bb_out_path), "w") as f:
        for addr in all_block_addrs:
            print >> f, "{:#x}".format(addr.getOffset())

    print("\nSuccess!")

if __name__ == "__main__":
    main()
