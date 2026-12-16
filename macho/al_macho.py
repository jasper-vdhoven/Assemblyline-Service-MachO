import plistlib
import uuid
from hashlib import sha1, sha256, sha384
from struct import unpack
from typing import Any

import asn1
from dissect.cstruct.utils import u8, u16, u32, u64
from lief import Function, Symbol

from macho.c_macho import c_macho
from macho.cd import CDHashTypes
from macho.oid import APPLE_OIDS


def extract_fn(fn: Function) -> dict:
    """
    Parses the Function object returned by LIEF and returns the desired information
    to calling function to be put into Assemblyline ResultSections

    :param fn: A LIEF Function object representing a parsed function in a binary.
    :return: A Dict containing the address, name, size, and value of the respective function.
    """
    return {
        "address": hex(fn.address),
        "name": fn.name,
        "size": fn.size,
        "value": fn.value,
    }


def extract_symbol(symbol: Symbol) -> dict:
    """
    Parses the Symbol object returned by LIEF and returns the desired information
    to calling function to be put into Assemblyline ResultSections

    :param symbol: A LIEF Symbol object representing a parsed symbol in a binary.
    :return: A Dict containing the name, type, description, value, and origin of a parsed symbol.
    """
    return {
        "name": symbol.name,
        "type": symbol.type.name,
        "description": symbol.description,
        "value": hex(symbol.value),
        "origin": symbol.origin.name,
    }


def map_vm_prot(vm_prot: int, segment_struct: dict[str, Any], seg_type: str) -> None:
    """
    Converts a memory protection integer value to its textual representation.
    :param vm_prot: A memory protection integer to be converted.
    :param segment_struct: A Dict containing information about a given segment that we are converting.
    :param seg_type: A string determining whether we are parsing the minimum or maximum
        memory protections for the segment.
    :return: Returns nothing as we are directly editing the given Dict.
    """
    match vm_prot:
        case 1:
            segment_struct[seg_type] = "R"
        case 2:
            segment_struct[seg_type] = "W"
        case 3:
            segment_struct[seg_type] = "R|W"
        case 4:
            segment_struct[seg_type] = "X"
        case 5:
            segment_struct[seg_type] = "R|X"
        case 6:
            segment_struct[seg_type] = "W|X"
        case 7:
            segment_struct[seg_type] = "R|W|X"
        case _:
            segment_struct[seg_type] = "Invalid Value"


class CodeSigningInfo(object):
    def __init__(
        self,
        code_directory=None,
        pre_encryption=None,
        entitlements=None,
        requirements=None,
    ):
        self.code_directory = code_directory
        self.pre_encryption = pre_encryption
        self.entitlements = entitlements
        self.requirements = requirements


def parse_entitlements(src_blob: Any, cs_rawmem: memoryview) -> Any | None:
    """
    Parse entitlements from a blob

    :param src_blob: Target blob containing entitlements to extract and parse
    :param cs_rawmem: Raw byte section
    :return: Parsed entitlements or None
    """
    cs_entitlements = c_macho.CS_GenericBlob(cs_rawmem[src_blob.offset :])

    match hex(cs_entitlements.magic):
        case "0xfade7171":
            print(
                f"Magic: {hex(cs_entitlements.magic)} == 'embedded entitlements' | Blob size: {cs_entitlements.length} | Data: {cs_entitlements.data[0:40]}..."
            )
            try:
                cs_entitlements.plist = plistlib.loads(cs_entitlements.data)
            except Exception as e:
                print(f"Got exception parsing plist data: {e}")
                cs_entitlements.plist = None
        case "0xfade7172":
            print(
                f"Magic: {hex(cs_entitlements.magic)}  == 'embedded DER encoded entitlements' | Blob size: {cs_entitlements.length} | Data: {cs_entitlements.data[0:40]}..."
            )
            print("No support for this yet!")
            cs_entitlements.plist = None
        case _:
            print(f"Got unexpected magic: {cs_entitlements.magic}!")
            cs_entitlements.plist = None

    return cs_entitlements


def parse_code_directory(src_blob: Any, cs_rawmem: memoryview) -> c_macho.CodeDirectory:
    """
    Parse the blob(s) containing the code signing information of a given Mach-O binary.

    :param src_blob: A Blob parsed with Dissect.Cstruct.
    :param cs_rawmem: A memoryview object containing the raw bytes parsed by LIEF.
    :return: A CodeDirectory object containing all the parsed code signing information.
    """
    progress_offset = src_blob.offset
    cs_codedir = c_macho.CodeDirectory(cs_rawmem[src_blob.offset :])
    progress_offset += cs_codedir.size

    if cs_codedir.version >= 0x20100:
        cs_codedir.scatterOffset, progress_offset = read_u32(
            data=cs_rawmem, offset=progress_offset, endian=">"
        )

        if cs_codedir.version >= 0x20200:
            cs_codedir.teamOffset, progress_offset = read_u32(
                data=cs_rawmem, offset=progress_offset, endian=">"
            )

            if cs_codedir.version >= 0x20300:
                cs_codedir.spare3, progress_offset = read_u32(
                    data=cs_rawmem, offset=progress_offset, endian=">"
                )
                cs_codedir.codeLimit64, progress_offset = read_u64(
                    data=cs_rawmem, offset=progress_offset, endian=">"
                )

                if cs_codedir.version >= 0x20400:
                    cs_codedir.execSegBase, progress_offset = read_u64(
                        data=cs_rawmem, offset=progress_offset, endian=">"
                    )
                    cs_codedir.execSegLimit, progress_offset = read_u64(
                        data=cs_rawmem, offset=progress_offset, endian=">"
                    )
                    cs_codedir.execSegFlags, progress_offset = read_u64(
                        data=cs_rawmem, offset=progress_offset, endian=">"
                    )

                    if cs_codedir.version >= 0x20500:
                        cs_codedir.runtime, progress_offset = read_u32(
                            data=cs_rawmem, offset=progress_offset, endian=">"
                        )
                        cs_codedir.preEncryptOffset, progress_offset = read_u32(
                            data=cs_rawmem, offset=progress_offset, endian=">"
                        )

                        if cs_codedir.version >= 0x20600:
                            cs_codedir.linkageHashType, progress_offset = read_u8(
                                data=cs_rawmem, offset=progress_offset, endian=">"
                            )
                            cs_codedir.linkageApplicationType, progress_offset = (
                                read_u8(
                                    data=cs_rawmem, offset=progress_offset, endian=">"
                                )
                            )
                            cs_codedir.linkageApplicationSubType, progress_offset = (
                                read_u16(
                                    data=cs_rawmem, offset=progress_offset, endian=">"
                                )
                            )
                            cs_codedir.linkageOffset, progress_offset = read_u32(
                                data=cs_rawmem, offset=progress_offset, endian=">"
                            )
                            cs_codedir.linkageSize, progress_offset = read_u32(
                                data=cs_rawmem, offset=progress_offset, endian=">"
                            )

    # Calculate CDHash itself
    cd_data = cs_rawmem[src_blob.offset : src_blob.offset + cs_codedir.length]
    cd_hash = None
    match cs_codedir.hashType:
        case CDHashTypes.SHA1.value:
            cd_hash = sha1(string=cd_data).hexdigest()
        case CDHashTypes.SHA256.value:
            cd_hash = sha256(string=cd_data).hexdigest()
        case CDHashTypes.SHA256Trunc.value:
            cd_hash = sha256(string=cd_data).hexdigest()[:20]
        case CDHashTypes.SHA384.value:
            cd_hash = sha384(string=cd_data).hexdigest()
        case _:
            print(f"Unknown hash type {cs_codedir.hashType}")
            cd_hash = "Unknown // Invalid Hash Type"

    cs_codedir.cdHash = cd_hash

    # Parse team ID info
    if cs_codedir.teamOffset > 0:
        rel_off = 0
        cs_codedir.teamString = ""

        while True:
            data = chr(cs_rawmem[cs_codedir.teamOffset + src_blob.offset + rel_off])
            if data == "\x00":
                print(f"Found following team ID: {cs_codedir.teamString}")
                break
            else:
                rel_off += 1
                cs_codedir.teamString += data
    elif cs_codedir.teamOffset == 0:
        cs_codedir.teamString = "N/a"

    # Parse identifier info
    if cs_codedir.identOffset > 0:
        rel_off = 0
        cs_codedir.identString = ""
        while True:
            """
            As we only have an offset at which the identifier strings starts and
            it is null-terminated, we iterate over the bytes until we hit a null-byte (0x00)
            """
            data = chr(cs_rawmem[cs_codedir.identOffset + src_blob.offset + rel_off])
            if data == "\x00":
                print(f"Found following identifier: {cs_codedir.identString}")
                break
            else:
                rel_off += 1
                cs_codedir.identString += data
    return cs_codedir


def read_u8(data, offset, endian):
    return u8(data[offset : offset + 1]), offset + endian


def read_u16(data, offset: int, endian: str = "<"):
    return u16(data[offset : offset + 2], endian=endian)


def read_u32(data, offset, endian):
    return u32(data[offset : offset + 4], endian=endian), offset + 4


def read_u64(data, offset, endian):
    return u64(data[offset : offset + 8], endian=endian), offset + 8


def read_bytes(data, offset, length):
    div_8 = length + (8 - (length % 8))
    correct_len = div_8 * 8
    return unpack(
        value=data[offset : offset + div_8], size=correct_len, endian=">"
    ), offset + div_8


def convert_oid(oid: str, oid_length: str) -> str:
    """

    :param oid: a dissect.cstruct char[] object containing an OID in encoded DER format.
    :param oid_length: The length of the OID to be decoded.
    :return: a string representing a decoded OID string.
    """
    full_oid: ByteString = bytes([0x6, oid_length]) + oid
    dec: asn1.Decoder = asn1.Decoder()
    dec.start(full_oid)
    tag: asn1.Tag = dec.peek()
    if tag.nr != asn1.Numbers.ObjectIdentifier:
        raise ValueError("Not a valid OID")
    _, oid_str = dec.read()
    return oid_str


def parse_expr(blob, offset):
    opcode, offset = read_u32(data=blob.data, offset=offset, endian=">")

    op_name = c_macho.ExprOp(opcode).name
    result = {"opcode": opcode, "op_name": op_name}

    match opcode:
        case c_macho.ExprOp.opFalse:
            print("0 - opFalse")
        case c_macho.ExprOp.opTrue:
            print("1 - opTrue")
        case c_macho.ExprOp.opIdent:
            print("2 - opIdent")
            op_ident = c_macho.opIdent(blob.data[offset:])
            offset += len(op_ident)
            result["op_data"] = op_ident
            print(
                f"\tident length: {op_ident.data_length} | ident str: {op_ident.data.decode()}"
            )
        case c_macho.ExprOp.opAppleAnchor:
            print("3 - opAppleAnchor")
        case c_macho.ExprOp.opAnchorHash:
            print("4 - opAnchorHash")
        case c_macho.ExprOp.opInfoKeyValue:
            print("5 - opInfoKeyValue")
        case c_macho.ExprOp.opAnd:
            print("6 - opAnd")
        case c_macho.ExprOp.opOr:
            print("7 - opOr")
        case c_macho.ExprOp.opCDHash:
            print("8 - opCDHash")
        case c_macho.ExprOp.opNot:
            print("9 - opNot")
        case c_macho.ExprOp.opInfoKeyField:
            print("10 - opInfoKeyField")
        case c_macho.ExprOp.opCertField:
            print("11 - opCertField")
            op_cert_field = c_macho.opCertField(blob.data[offset:])
            offset += len(op_cert_field)
            result["op_data"] = op_cert_field
            print(
                f"\tUNK1: {op_cert_field.unknown1} | Field length: {op_cert_field.certfield_length} | Cert Field: {op_cert_field.certfield} | UNK2: {op_cert_field.unknown2} | Value length: {op_cert_field.certvalue_length} | Cert Value: {op_cert_field.certvalue}"
            )
        case c_macho.ExprOp.opTrustedCert:
            print("12 - opTrustedCert")
        case c_macho.ExprOp.opTrustedCerts:
            print("13 - opTrustedCerts")
        case c_macho.ExprOp.opCertGeneric:
            print("14 - opCertGeneric")
            op_cert_generic = c_macho.opCertGeneric(blob.data[offset:])
            offset += len(op_cert_generic)
            result["op_data"] = op_cert_generic

            # Convert OID to str
            oid_str = convert_oid(op_cert_generic.data, op_cert_generic.data_length)
            op_cert_generic.oid_str = oid_str

            # Convert to human friendly OID string
            friendly_oid = APPLE_OIDS.get(oid_str, "Unknown OID")
            op_cert_generic.friendly_oid = friendly_oid

            print(
                f"\tSlot: {op_cert_generic.slot} | data length: {op_cert_generic.data_length} | OID: {op_cert_generic.data} | OID str: {oid_str} | Friendly OID: {friendly_oid} | UNK: {op_cert_generic.unknown}"
            )
        case c_macho.ExprOp.opAppleGenericAnchor:
            print("15 - opAppleGenericAnchor")
        case c_macho.ExprOp.opEntitlementField:
            print("16 - opEntitlementField")
        case c_macho.ExprOp.opCertPolicy:
            print("17 - opCertPolicy")
        case c_macho.ExprOp.opNamedAnchor:
            print("18 - opNamedAnchor")
        case c_macho.ExprOp.opNamedCode:
            print("19 - opNamedCode")
        case c_macho.ExprOp.opPlatform:
            print("20 - opPlatform")
        case c_macho.ExprOp.opNotarized:
            print("21 - opNotarized")

    return result, offset


def parse_req_blob(blob, start) -> list[Any]:
    offset = start
    expressions = []

    while offset < blob.data_length - 8:
        expr, offset = parse_expr(blob, offset)
        expressions.append(expr)

    return expressions


def parse_code_signing_requirements(src_blob: Any, cs_rawmem: memoryview) -> Any:
    blob = c_macho.CS_RequirementsBlob(cs_rawmem[src_blob.offset :])
    requirements = []

    match hex(blob.magic):
        case "0xfade0c01":
            offset = 0
            print("Magic: 0xFADE0C01 -> Requirements Vector")
            print(f"Number of requirements: {blob.count} | Length: {blob.length}")
            for i in range(blob.count):
                slot_type, offset = read_u32(data=blob.data, offset=offset, endian=">")
                blob_offset, offset = read_u32(
                    data=blob.data, offset=offset, endian=">"
                )
                req_blob = c_macho.CS_Requirement(blob.data[offset:])
                requirements = parse_req_blob(blob=req_blob, start=0)
        case "0xfade0c00":
            print("Magic: 0xFADE0C00 -> Single requirements blob")
            requirements = parse_req_blob(blob=blob, start=0)
        case _:
            print(f"Unknown magic: {hex(blob.magic)}")

    return requirements


class AlMachO:
    # TODO: make all these default to 'False' when service is finished; 'True' is only for testing
    def __init__(
        self,
        data=None,
        binary=None,
        extract_functions=True,
        extract_symbols=True,
        extract_bindings=True,
    ):
        if data is not None:
            self.__dict__.update(data)
            return

        if extract_functions:
            self.exported_functions = [
                extract_fn(fn) for fn in binary.exported_functions
            ]
            self.functions = [extract_fn(fn) for fn in binary.functions]
            # This results in the same list as imported_symbols; but this one contains fewer data
            # self.imported_functions = [extract_fn(fn) for fn in binary.imported_functions]

        self.entrypoint = hex(binary.entrypoint)
        self.fat_offset = hex(binary.fat_offset)
        self.image_base = hex(binary.imagebase)
        self.platform = binary.platform.name
        self.is_ios = binary.is_ios
        self.is_macos = binary.is_macos
        self.is_pie = binary.is_pie
        self.has_code_signature = binary.has_code_signature
        try:
            self.uuid = str(uuid.UUID(bytes=bytes(binary.uuid.uuid)))
        except AttributeError:
            self.uuid = None
        self.virtual_size = binary.virtual_size

        self.header = {
            "cpu_type": binary.header.cpu_type.name,
            "cpu_subtype": binary.header.cpu_subtype,
            "file_type": binary.header.file_type.name,
            "flags": "|".join([flag.name for flag in binary.header.flags_list]),
            "number_of_commands": binary.header.nb_cmds,
            "size_of_commands": binary.header.sizeof_cmds,
        }

        self.segments = []
        for segment in binary.segments:
            segment_struct = {
                "file_offset": segment.file_offset,
                "file_size": segment.file_size,
                "flags": segment.flags,
                "index": segment.index,
                "number_of_sections": segment.numberof_sections,
                "name": segment.name,
                "virtual_address": segment.virtual_address,
                "virtual_size": segment.virtual_size,
                "init_protection": segment.init_protection,
                "max_protection": segment.max_protection,
            }

            """
            Memory protection is returned as an int and lief does not handle
            bitfields so we have to map them ourselves.
            """
            if segment_struct["init_protection"] != 0:
                map_vm_prot(
                    vm_prot=segment.init_protection,
                    segment_struct=segment_struct,
                    seg_type="init_protection",
                )

            if segment_struct["max_protection"] != 0:
                map_vm_prot(
                    vm_prot=segment.max_protection,
                    segment_struct=segment_struct,
                    seg_type="max_protection",
                )

            if len(segment.sections):
                segment_struct["sections"] = []
                for section in segment.sections:
                    section_struct = {
                        "segment_name": section.segment_name,
                        "name": section.name,
                        "type": section.type.name,
                    }
                    segment_struct["sections"].append(section_struct)

            if len(segment.relocations):
                segment_struct["relocations"] = []
                for reloc in segment.relocations:
                    relocation_struct = {
                        "origin": reloc.origin.name,
                        "address": hex(reloc.address),
                    }
                    segment_struct["relocations"].append(relocation_struct)
            self.segments.append(segment_struct)

        self.libraries = []
        for library in binary.libraries:
            library_struct = {
                "name": library.name,
                "timestamp": library.timestamp,
                "compatibility_version": ".".join(
                    map(str, library.compatibility_version)
                ),
                "current_version": ".".join(map(str, library.current_version)),
            }
            self.libraries.append(library_struct)

        if binary.build_version:
            self.build_version = {
                "min_os": ".".join(map(str, binary.build_version.minos)),
                "platform": binary.build_version.platform.name,
                "sdk": ".".join(map(str, binary.build_version.sdk)),
                "linker": "".join([str(tool) for tool in binary.build_version.tools]),
            }
        else:
            self.build_version = {}

        self.load_commands = []
        for command in binary.commands:
            load_command_struct = {
                "type": command.command.name,
                "offset": command.command_offset,
                "size": command.size,
            }
            self.load_commands.append(load_command_struct)

        # Parse CODE_SIGNATURE load command
        if binary.has_code_signature:
            cs_rawmem: memoryview = binary.code_signature.content.tobytes()
            sb = c_macho.CS_SuperBlob(cs_rawmem)
            bi = []
            code_dir, entitlements, requirements = None, None, None

            for i in range(sb.count):
                blob_index = c_macho.CS_BlobIndex(cs_rawmem[(12 + (i * 8)) :])
                bi.append(blob_index)

            for blob in bi:
                if blob.type == 0:
                    print(f"Blob type: 0 | offset: {blob.offset} -> Code Directory")
                    code_dir = parse_code_directory(src_blob=blob, cs_rawmem=cs_rawmem)
                if blob.type == 2:
                    print(f"Blob type: 2 | offset: {blob.offset} -> Requirements")
                    requirements = parse_code_signing_requirements(
                        src_blob=blob, cs_rawmem=cs_rawmem
                    )
                if blob.type == 5:
                    print(f"Blob type: 5 | offset: {blob.offset} -> Entitlements")
                    entitlements = parse_entitlements(
                        src_blob=blob, cs_rawmem=cs_rawmem
                    )
                if blob.type == 7:
                    print(f"Blob type: 7 | offset: {blob.offset} -> DER Entitlements")

                if blob.type == 65536:
                    print(f"Blob type: 65536 | offset: {blob.offset} -> CMS Signature")

            self.code_signing_info = CodeSigningInfo(
                code_directory=code_dir,
                entitlements=entitlements,
                requirements=requirements,
            )

        self.sections = []
        for section in binary.sections:
            section_struct = {
                "type": section.type.name,
                "segment": {
                    "file_offset": section.segment.file_offset,
                    "name": section.segment.name,
                    "numberof_sections": section.segment.numberof_sections,
                },
                "segment_name": section.segment_name,
                "reserved1": section.reserved1,
                "reserved2": section.reserved2,
                "reserved3": section.reserved3,
                "relocations": [],
                "relocation_offset": section.relocation_offset,
                "numberof_relocations": section.numberof_relocations,
                "flags": section.flags.name,
                "alignment": section.alignment,
                "entropy": section.entropy,
            }

            for reloc in section.relocations:
                reloc_struct = {
                    "address": reloc.address,
                    "origin": reloc.origin.name,
                    "type": reloc.type.name,
                }
                section_struct["relocations"].append(reloc_struct)

            self.sections.append(section_struct)

        if extract_symbols:
            self.symbols = []
            for symbol in binary.symbols:
                symbol_struct = {
                    "binding_info": "",
                    "category": symbol.category.name,
                    "demangled_name": symbol.demangled_name,
                    "description": symbol.description,
                    "has_binding_info": symbol.has_binding_info,
                    "is_external": symbol.is_external,
                    "library": symbol.library,
                }

                try:
                    symbol_struct["library"] = symbol.library.name
                except AttributeError:
                    continue

                self.symbols.append(symbol_struct)

            self.exported_symbols = [
                extract_symbol(symbol) for symbol in binary.exported_symbols
            ]
            self.imported_symbols = [
                extract_symbol(symbol) for symbol in binary.imported_symbols
            ]

        if extract_bindings:
            self.bindings = []
            for binding in binary.bindings:
                bindings_struct = {
                    "address": hex(binding.address),
                    "has_library": binding.has_library,
                    "has_segment": binding.has_segment,
                    "has_symbol": binding.has_symbol,
                    "library": None,
                    "library_ordinal": binding.library_ordinal,
                    "segment": None,
                    "symbol": None,
                    "weak_import": binding.weak_import,
                }

                # Parse segment command here
                if binding.has_segment:
                    bindings_struct["segment"] = {
                        "name": binding.segment.name,
                        "index": binding.segment.index,
                    }

                # parse library here
                if binding.has_library:
                    bindings_struct["library"] = {
                        "name": binding.library.name,
                    }

                # Parse symbol here
                if binding.has_symbol:
                    bindings_struct["symbol"] = {
                        "demangled_name": binding.symbol.demangled_name,
                        "type": binding.symbol.type.name,
                        "origin": binding.symbol.origin.name,
                    }

                self.bindings.append(bindings_struct)
