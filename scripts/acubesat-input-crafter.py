#!/usr/bin/python3 -u

import re
import sys
import os
import subprocess

try:
    from cobs import cobs
except ImportError:
    print("The 'cobs' module is required. Install it using 'pip install cobs'")
    sys.exit(1)

# input_file = "/home/ubuntu/hoedur-pub-radsim/corpus/SAT_acubesat_FLAVORS_81_plain-hoedur/aggregate/yaml-inputs/exit/input-2920.yaml"
input_file = "/home/ubuntu/hoedur-pub-radsim/scripts/helpers/input-2912.template.yaml"

yaml_folder = "/home/ubuntu/hoedur-pub-radsim/corpus/SAT_acubesat_FLAVORS_81_plain-hoedur/aggregate/yaml-inputs/exit/"

bin_folder_root = "/home/ubuntu/hoedur-pub-radsim/corpus/SAT_acubesat_FLAVORS_81_plain-hoedur/aggregate/raw-inputs/"
bin_folder = os.path.join(bin_folder_root, "input")

new_corpus_name = "/home/ubuntu/hoedur-pub-radsim/corpus/SAT_acubesat_FLAVORS_81_plain-hoedur/aggregate/crafted.corpus.tar.zst"

SINGLE_RUN = False

bit_template = \
    """\
          - Bits:
              bits: 8
              value: VALUE_MARKER \
    """

def serialize_vals(vals):
    return "\n".join([bit_template.replace("VALUE_MARKER", str(val)) for val in vals])


def build_ecss_tc():
    version_number = 0  # 3 bits
    packet_type = 1     # 1 bit, 0=telemetry, 1=telecommand
    secondary_header_flag = 1  # 1 bit
    apid = apid & 0x07FF  # 11 bits



def generate_ecss_telecommand(service_type, subservice_type, apid=1, seq_count=0, user_data=b''): # source_id=0,
    """
    Generate an ECSS Telecommand packet.

    Parameters:
        service_type (int): The service type (1 byte)
        subservice_type (int): The service subtype (1 byte)
        apid (int): Application Process Identifier (11 bits)
        seq_count (int): Packet sequence count (14 bits)
        source_id (int): Source ID (2 bytes)
        user_data (bytes): User data field

    Returns:
        bytes: The ECSS Telecommand packet bytes
    """
    # Build the primary header
    version_number = 0  # 3 bits
    packet_type = 1     # 1 bit, 0=telemetry, 1=telecommand
    secondary_header_flag = 1  # 1 bit
    apid = apid & 0x07FF  # 11 bits
    ccsds_secondary_header = 0
    tc_packet_pus_version_num = 1
    ack_type = 0b1001

    first_header_word = ((version_number & 0x07) << 13) | ((packet_type & 0x01) << 12) | ((secondary_header_flag & 0x01) << 11) | (apid & 0x07FF)

    sequence_flags = 0x03  # 2 bits, 0x03=standalone packet
    seq_count = seq_count & 0x3FFF  # 14 bits

    packet_seq_control = ((sequence_flags & 0x03) << 14) | (seq_count & 0x3FFF)

    # Convert header words to bytes
    primary_header = first_header_word.to_bytes(2, 'big') + packet_seq_control.to_bytes(2, 'big')

    packet_data_field_header = ((ccsds_secondary_header & 0x01) << 7) | ((tc_packet_pus_version_num & 0x01) << 4) | (ack_type & 0b1111)

    # Packet data length
    # Total length of secondary header and data field, minus 1
    # Secondary header includes Service Type (1 byte), Subservice Type (1 byte), Source ID (2 bytes)
    secondary_header_length = 4
    data_length = len(user_data)
    packet_data_length = secondary_header_length + data_length - 1  # Minus 1 as per standard

    # Append packet data length to primary header
    primary_header += packet_data_length.to_bytes(2, 'big')

    # # Build secondary header
    secondary_header = packet_data_field_header.to_bytes(1, 'big') + service_type.to_bytes(1, 'big') + subservice_type.to_bytes(1, 'big')

    # # Build packet
    packet = primary_header + secondary_header + user_data

    return packet


def do_acubesat_checks(tc):
    PrimaryHeaderSize = 6
    assert len(tc) > 5

    if tc[0] & 0x10 == 0:
        print("It's a TM")
        assert len(tc) > 10 #  MessageParser::parseECSSTCHeader
    else:
        print("It's a TC")

        non_header = tc[6:]
        assert len(non_header) > 4 #  MessageParser::parseECSSTCHeader

        print(f"ServiceType: {non_header[1]}")
        print(f"SubServiceType: {non_header[2]}")


# SERVICE_TYPES = [0x03, 0x04, 0x05, 0x06, 0x08, 0x0B, 0x0B]

generated_packets = []

for service_type in range(0x20):

    if service_type == 0xf:
        max_len = 0x20
    elif service_type == 0xb:
        max_len = 0x12
    else:
        max_len = 10

    for subservice_type in range(max_len):
        tc = generate_ecss_telecommand(service_type, subservice_type, apid=0x1337, user_data=b"\x00\0x01")

        print(tc.hex().upper())
        do_acubesat_checks(tc)

        encoded_packet = cobs.encode(tc)
        # Add a zero for the acubesat parsing
        encoded_packet += b"\x00"
        print(encoded_packet.hex().upper())
        generated_packets.append(encoded_packet)

        print("-----")
        if SINGLE_RUN:
            break
    if SINGLE_RUN:
        break

def convert_input(filename_id):
    print(f"Converting {filename_id}")
    input_dir = yaml_folder
    output_dir = bin_folder
    cmd = [
        "cargo", "run", "--bin", "hoedur-convert-input", "--release", "--",
        "--input-format", "yaml",
        "--output-format", "binary",
        os.path.join(input_dir, f"input-{filename_id}.yaml"),
        os.path.join(output_dir, f"input-{filename_id}.bin"),
    ]
    subprocess.call(cmd, cwd="/home/ubuntu/hoedur")

# Read the entire YAML file as text
with open(input_file, 'r') as f:
    orig_yaml_text = f.read()

running_id = 1000000
for packet in generated_packets:
    yaml_bits_stream = serialize_vals(packet)
    yaml_text = orig_yaml_text.replace("STREAM_MARKER", yaml_bits_stream).replace("INPUT_ID_MARKER", str(running_id))

    outputfile = os.path.join(yaml_folder, f"input-{running_id}.yaml")
    with open(outputfile, "w") as f:
        f.write(yaml_text)

    if SINGLE_RUN:
        break

    convert_input(running_id)
    running_id += 1

# pack_corpus_cmd = [
#     "tar", "--zstd", "-cvf", "../crafted.corpus.tar.zst", "*"
# ]

# subprocess.call(pack_corpus_cmd, cwd=)

# for f in ~/hoedur-pub-radsim/corpus/SAT_acubesat_FLAVORS_81_plain-hoedur/aggregate/yaml-inputs/exit/*; do echo $f; done