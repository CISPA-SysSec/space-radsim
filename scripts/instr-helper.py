import sys
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
except ImportError:
    print("Capstone library is not installed. Please install it using 'pip install capstone'.")
    sys.exit(1)

def generate_and_disassemble_single_bit_flips(opcode, bit_length):
    """
    Generate all possible opcodes by flipping each bit individually in the original opcode,
    and disassemble them to print the actual instruction.

    :param opcode: The original opcode as an integer.
    :param bit_length: The bit length of the opcode (16 or 32 for ARM Thumb-2).
    """
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    flipped_opcodes = []

    instructions = list(md.disasm(opcode.to_bytes(bit_length//8, byteorder='big'), 0x1000))
    if instructions:
        for insn in instructions:
            print(f"Original Instr: 0x{opcode:0{bit_length // 4}X}:\t{insn.mnemonic}\t{insn.op_str}")
    else:
        print(f"Original: 0x{opcode:0{bit_length // 4}X}:\tInvalid instruction")

    for i in range(bit_length):
        # Flip the i-th bit using XOR operation
        flipped_opcode = opcode ^ (1 << i)
        flipped_opcodes.append(flipped_opcode)

        # Convert the opcode to bytes (little-endian)
        if bit_length == 16:
            opcode_bytes = flipped_opcode.to_bytes(2, byteorder='big')
        elif bit_length == 32:
            opcode_bytes = flipped_opcode.to_bytes(4, byteorder='big')
        else:
            raise ValueError("Invalid bit length. Should be 16 or 32.")

        # Disassemble the opcode
        instructions = list(md.disasm(opcode_bytes, 0x1000))
        if instructions:
            for insn in instructions:
                print(f"Flipped bit {i}: 0x{flipped_opcode:0{bit_length // 4}X}:\t{insn.mnemonic}\t{insn.op_str}")
        else:
            print(f"Flipped bit {i}: 0x{flipped_opcode:0{bit_length // 4}X}:\tInvalid instruction")

# Example usage:
# Original 16-bit opcode (e.g., 0xAAAA)
original_opcode = 0x4ff6f573
bit_length = 32

# Generate and disassemble all single-bit flip opcodes
generate_and_disassemble_single_bit_flips(original_opcode, bit_length)
