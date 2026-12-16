import json
import re

import lief
from assemblyline_v4_service.common.base import ServiceBase
from assemblyline_v4_service.common.request import Heuristic, ServiceRequest
from assemblyline_v4_service.common.result import (
    BODY_FORMAT,
    Result,
    ResultSection,
    ResultTableSection,
    TableRow,
)
from lief.MachO import FatBinary

from macho import al_macho, ident
from macho.al_macho import AlMachO, CodeSigningInfo
from macho.cd import CDFlags, CDHashTypes

# Disable lief logging
lief.logging.disable()


class MachO(ServiceBase):
    def __init__(self, config: dict | None = None):
        super().__init__(config)
        self.macho = None
        self.request = None
        self.file_res = None
        self.lief_binary = None

    def add_header(self, p_res: ResultSection) -> None:
        """
        Parses the Mach-O header received from LIEF and adds it as a ResultSection to the
        ResultSection of the currently analysed Mach-O binary.

        :param p_res: The ResultSection of the analysed Mach-O binary.
        :return: Returns nothing as any results are directly added to the ResultSection of the analysed
            Mach-O binary if applicable.
        """
        ResultSection(
            title_text="Header",
            body_format=BODY_FORMAT.KEY_VALUE,
            body=json.dumps(
                {
                    "Entrypoint": self.macho.entrypoint,
                    "CPU Type": self.macho.header.get("cpu_type", None),
                    "CPU Subtype": self.macho.header.get("cpu_subtype", None),
                    "File Type": self.macho.header.get("file_type", None),
                    "Flags": self.macho.header.get("flags", None),
                    "Number of Load Commands": self.macho.header.get(
                        "number_of_commands", None
                    ),
                    "Size of Load Commands": self.macho.header.get(
                        "size_of_commands", None
                    ),
                    "Minimum OS Version": self.macho.build_version.get("min_os", None),
                    "Platform": self.macho.build_version.get("platform", None),
                    "SDK Version": self.macho.build_version.get("sdk", None),
                    "Linker Information": self.macho.build_version.get("linker", None),
                    "Image Base": self.macho.image_base,
                    "Is iOS Image": self.macho.is_ios,
                    "Is macOS Image": self.macho.is_macos,
                    "Position Independent": self.macho.is_pie,
                    "Image UUID": self.macho.uuid,
                    "Image Virtual Size": self.macho.virtual_size,
                    "Has Code Signing Info": self.macho.has_code_signature,
                }
            ),
            parent=p_res,
        )

    def add_sections(self, p_res: ResultSection) -> None:
        """
        Adds the available sections parsed by LIEF to the ResultSection of the currently
        analysed Mach-O binary. If no sections are available, the function directly returns nothing.

        :param p_res: The ResultSection of the analysed Mach-O binary.
        :return: Returns nothing as any results are directly added to the ResultSection of the analysed
            Mach-O binary if applicable.
        """
        if len(self.macho.sections) == 0:
            return

        res: ResultSection = ResultSection("Sections")
        for s in self.macho.sections:
            sub_res = ResultSection(
                title_text=f"Section - {s.get('segment_name')}",
                body_format=BODY_FORMAT.KEY_VALUE,
                body=json.dumps(
                    {
                        "Type": s.get("type", None),
                        "Name": s.get("segment_name", None),
                        "Flags": s.get("flags", None),
                        "Alignment": s.get("alignment", None),
                        "Relocation Offset": s.get("relocation_offset", None),
                        "Number of Relocations": s.get("numberof_relocations", None),
                        "Section Entropy": s.get("entropy", None),
                        "Segment Name": s.get("segment", {}).get("name", None),
                        "Reserved1": s.get("reserved1", None),
                        "Reserved2": s.get("reserved2", None),
                        "Reserved3": s.get("reserved3", None),
                    }
                ),
                parent=res,
            )

            # TODO: Add Mach-O ODM tags so that these can actually be added as tags
            # if s["segment_name"] != "":
            #     sub_res.add_tag("file.macho.sections.name", s["segment_name"])

            if len(s.get("relocations", {})):
                reloc_res: ResultSection = ResultSection("Relocations")
                for reloc in s["relocations"]:
                    reloc_res.add_line(f"Origin: {reloc.origin}")
                    reloc_res.add_line(f"Reloc Address: {reloc.address}")
                sub_res.add_subsection(reloc_res)

            if s["entropy"] > 7.5:
                sub_res.set_heuristic(2)

        p_res.add_subsection(res)

    def add_segments(self, p_res: ResultSection):
        """
        Adds the parsed segments from LIEF to the ResultSection of the currently analysed
        Mach-O binary. If no segments are available, the functions returns nothing.

        :param p_res: The ResultSection of the analysed Mach-O binary.
        :return: Returns nothing as any results are directly added to the ResultSection of the analysed
            Mach-O binary if applicable.
        """
        if len(self.macho.segments) == 0:
            return

        res: ResultSection = ResultSection("Segments")
        for s in self.macho.segments:
            sub_res: ResultSection = ResultSection(
                title_text=f"Segment - {s.get('name', None)}",
                body_format=BODY_FORMAT.KEY_VALUE,
                parent=res,
                body=json.dumps(
                    {
                        "Virtual Address": s.get("virtual_address", None),
                        "Virtual Size": s.get("virtual_size", None),
                        "File Offset": s.get("file_offset", None),
                        "File Size": s.get("file_size", None),
                        "Max Protections": s.get("max_protection", None),
                        "Initial Protection": s.get("init_protection", None),
                        "Number of Sections": s.get("number_of_sections", None),
                        "Flags": s.get("flags", None),
                    }
                ),
            )

            if len(s.get("sections", [])):
                section_res: ResultSection = ResultSection(
                    title_text="Segment Sections",
                    parent=sub_res,
                )
                # TODO: make it so that this returns ONE dictionary that we can then dump into a ResultSection
                for section in s["sections"]:
                    section_res.add_line(f"Section Name: {section.get('name', None)}")

        p_res.add_subsection(res)

    # TODO: add heuristic for missing libraries.
    def add_libraries(self, p_res: ResultSection):
        """
        Adds the parsed libraries from LIEF and adds them to the ResultSection of the currently
        analysed Mach-O binary. If no libraries are available, the function returns nothing.

        :param p_res: The ResultSection of the analysed Mach-O binary.
        :return: Returns nothing as any results are directly added to the ResultSection of the analysed
            Mach-O binary if applicable.
        """
        if len(self.macho.libraries) == 0:
            heur: Heuristic = Heuristic(4)
            ResultSection(heur.name, heuristic=heur, parent=p_res)
            return

        res: ResultSection = ResultSection("Libraries")
        for lib in self.macho.libraries:
            r = ResultSection(
                title_text=f"Library - {lib.get('name', None)}",
                body_format=BODY_FORMAT.KEY_VALUE,
                parent=res,
                body=json.dumps(
                    {
                        "Timestamp": lib.get("timestamp", None),
                        "Compatibility Version": lib.get("compatibility_version", None),
                        "Current Version": lib.get("current_version", None),
                    }
                ),
            )

            if lib.get("current_version", "0.0.0") == "0.0.0":
                heuristic = Heuristic(14)
                ResultSection(
                    title_text=heuristic.name,
                    body_format=BODY_FORMAT.KEY_VALUE,
                    body=json.dumps(
                        {
                            "dylib name": lib.get("name", None),
                            "dylib current version": lib.get("current_version", None),
                            "Additional context": heuristic.description,
                        }
                    ),
                    parent=r,
                    heuristic=heuristic,
                )

            if lib.get("compatibility_version", "0.0.0") == "0.0.0":
                heuristic = Heuristic(15)
                ResultSection(
                    title_text=heuristic.name,
                    body_format=BODY_FORMAT.KEY_VALUE,
                    body=json.dumps(
                        {
                            "dylib name": lib.get("name", None),
                            "dylib compatibility version": lib.get(
                                "compatibility_version", None
                            ),
                            "Additional context": heuristic.description,
                        }
                    ),
                    parent=r,
                    heuristic=heuristic,
                )

            # TODO: do similar heuristic for timestamp value

        p_res.add_subsection(res)

    def add_load_commands(self, p_res: ResultSection) -> None:
        """
        Checks whether the binary contains any load commands, and if so, adds them as ResultSections to the
        ResultSection of the currently analysed Mach-O binary. This function also checks for the presence of
        code signing information.

        :param p_res: The ResultSection of the analysed Mach-O binary.
        :return: Returns nothing as any results are directly added to the ResultSection of the analysed
            Mach-O binary if applicable.
        """
        if len(self.macho.load_commands) == 0:
            return

        if self.macho.has_code_signature is not True:
            heur: Heuristic = Heuristic(10)
            ResultSection(
                title_text="Mach-O has no Code Signing Information",
                parent=p_res,
                heuristic=heur,
                body_format=BODY_FORMAT.KEY_VALUE,
                body=json.dumps(
                    {
                        "Description": heur.description,
                        "Name": self.request.file_name,
                    }
                ),
            )

        res: ResultSection = ResultSection("Load Commands")
        for lc in self.macho.load_commands:
            ResultSection(
                title_text=f"Load Command - {lc.get('type', None)}",
                body_format=BODY_FORMAT.KEY_VALUE,
                parent=res,
                body=json.dumps(
                    {
                        "Offset": lc.get("offset", None),
                        "Size": lc.get("size", None),
                    }
                ),
            )

        p_res.add_subsection(res)

    def add_code_signing_info(self, p_res: ResultSection) -> None:
        """
        Checks whether the current Mach-O binary contains any code signing information. If this information
        is present, the function adds the results as a ResultSection. If the information is absent, a Heuristic
        is added to highlight this abnormality.

        :param p_res: The ResultSection of the analysed Mach-O binary.
        :return: Returns nothing as any results are directly added to the ResultSection of the analysed
            Mach-O binary if applicable.
        """
        if self.macho.has_code_signature is False:
            return

        pttrn = re.compile(
            r"[0-9a-fA-F]{32,40}-arm64\.out",
            flags=re.IGNORECASE,
        )
        cs_info: CodeSigningInfo = self.macho.code_signing_info

        res: ResultSection = ResultSection(
            title_text="Code Signing Information",
            parent=p_res,
        )

        is_platform = False
        if cs_info.code_directory.platform == 0x10:
            is_platform = True

        # Add Code Directory Information
        cd = ResultSection(
            title_text="Code Directory",
            parent=res,
            body_format=BODY_FORMAT.KEY_VALUE,
            body=json.dumps(
                {
                    "Magic": hex(cs_info.code_directory.magic),
                    "Flags": f"{CDFlags(cs_info.code_directory.flags).name} ({hex(cs_info.code_directory.flags)})",
                    "Hash Type": CDHashTypes(cs_info.code_directory.hashType).name,
                    "Hash Size": cs_info.code_directory.hashSize,
                    "Is Platform Binary": f"{is_platform} ({hex(cs_info.code_directory.platform)})",
                    "Code Directory Hash": f"{cs_info.code_directory.cdHash} (computed)",
                    "Identifier String": cs_info.code_directory.identString,
                    "Team ID String": cs_info.code_directory.teamString or None,
                    "Version": hex(cs_info.code_directory.version),
                }
            ),
        )
        matches = re.search(pattern=pttrn, string=cs_info.code_directory.identString)

        if cs_info.code_directory.identString is not None and (
            matches or cs_info.code_directory.identString in ident.suspicious_ident
        ):
            ResultSection(
                title_text="Suspicious Identifier String",
                parent=cd,
                heuristic=Heuristic(11),
                body_format=BODY_FORMAT.KEY_VALUE,
                body=json.dumps(
                    {
                        "Description": Heuristic(11).description,
                        "Ident String:": cs_info.code_directory.identString,
                        "Mach-O Hash": self.request.sha256,
                    }
                ),
            )

        if is_platform and not cs_info.code_directory.identString.startswith(
            "com.apple."
        ):
            print("Platform Binary but not 'com.apple.' ident string!!!")
            ResultSection(
                title_text="Platform Binary Without Apple Identifier",
                parent=cd,
                heuristic=Heuristic(13),
                body_format=BODY_FORMAT.KEY_VALUE,
                body=json.dumps(
                    {
                        "Description": Heuristic(13).description,
                        "Ident String:": cs_info.code_directory.identString,
                        "Mach-O Hash": self.request.sha256,
                    }
                ),
            )

        if cs_info.code_directory.flags == 0x2 | 0x20002:
            ResultSection(
                title_text="Binary is Ad-Hoc Signed",
                parent=cd,
                heuristic=Heuristic(12),
                body_format=BODY_FORMAT.KEY_VALUE,
                body=json.dumps(
                    {
                        "Description": Heuristic(12).description,
                        "Mach-O Hash": self.request.sha256,
                        "Ident String:": cs_info.code_directory.identString,
                    }
                ),
            )

        # Add Entitlements
        if cs_info.entitlements is not None:
            e_res: ResultTableSection = ResultTableSection(
                title_text="Entitlements Granted for Mach-O Binary",
                parent=res,
                body_format=BODY_FORMAT.TABLE,
            )

            for k, v in cs_info.entitlements.plist.items():
                e_res.add_row(TableRow({"Entitlement Name": k, "Value": v}))

        # Add Requirements
        if cs_info.requirements is not None:
            req_res = ResultSection(
                title_text="Code Signing Requirements",
                parent=res,
                body_format=BODY_FORMAT.TEXT,
            )

            fmt_req = ""

            for req in cs_info.requirements:
                fmt_req += self.format_req_result(requirement=req)

            req_res.add_line(fmt_req)

        return

    def format_req_result(self, requirement):
        match_op = ""
        slot = ""
        data = ""

        match requirement.get("op_name"):
            case "opTrue":
                data = "true"
            case "opAnd":
                data = " and"
            case "opOr":
                data = " or"
            case "opIdent":
                data = f' identifier "{requirement.get("op_data").data.decode()}"'
            case "opAppleGenericAnchor":
                data = (
                    " anchor apple generic */ signed by an Apple-issued certificate */"
                )
            case "opCertGeneric":
                op_data = requirement.get("op_data")
                match op_data.slot:
                    case 1:
                        slot = op_data.slot
                    case 0:
                        slot = "leaf"

                match op_data.unknown:
                    case 0:
                        match_op = "exists"

                data = f" certificate {slot}[field.{op_data.oid_str} */ {match_op}; {op_data.friendly_oid} */"
            case "opCertField":
                op_data = requirement.get("op_data", " <unk> ")
                data = f'certificate leaf[{op_data.certfield.decode()}] = "{op_data.certvalue.decode()}" /* Team ID for an Apple-issued developer certificate */'
            case _:
                data = requirement.get("op_name", " <unk> ")

        return data if data is not None else " <unk> "

    def check_symbols(self, p_res: ResultSection) -> None:
        """
        Check the current Mach-O binary results and check whether any symbol information is present.
        If no symbol information is present, create a ResultSection and add it to the current Mach-O binary.

        :param p_res: The ResultSection of the analysed Mach-O binary.
        :return: Returns nothing as any results are directly added to the ResultSection of the analysed
            Mach-O binary if applicable.
        """
        if len(self.macho.symbols) == 0:
            heur: Heuristic = Heuristic(8)
            ResultSection(
                heur.name, body=heur.description, heuristic=heur, parent=p_res
            )

    def check_build_info(self, p_res: ResultSection) -> None:
        """
        Check whether the analysed Mach-O binary contains any build info. If the binary contains no
        build info, a Heuristic is added to indicate this abnormal characteristic.

        :param p_res: The ResultSection of the analysed Mach-O binary.
        :return: Returns nothing as any results are directly added to the ResultSection of the analysed
            Mach-O binary if applicable.
        """
        if len(self.macho.build_version) == 0:
            heur: Heuristic = Heuristic(9)
            ResultSection(
                heur.name,
                body=heur.description,
                heuristic=heur,
                parent=p_res.subsections[0],
            )

    def execute(self, request: ServiceRequest) -> None:
        """
        Main service body which receives an eligible file from the Assemblyline Dispatcher.

        :param request: A ServiceRequest containing a file to be analysed from the Assemblyline Dispatcher.
        :return: Returns nothing as any results are directly added to the initial request's results.
        """
        request.result = Result()

        self.lief_binary: FatBinary | None = lief.MachO.parse(request.file_path)
        self.file_res: Result = request.result
        self.request: ServiceRequest = request

        if self.lief_binary is None:
            res: ResultSection = ResultSection(
                "This file looks like a Mach-O binary but failed loading",
                heuristic=Heuristic(1),
            )
            self.file_res.add_section(res)
            return

        for macho in self.lief_binary:
            self.macho: AlMachO = al_macho.AlMachO(binary=macho)
            sub_res: ResultSection = ResultSection(
                f"{self.macho.header['cpu_type']} Mach-O Binary Results"
            )

            self.add_header(sub_res)
            self.add_sections(sub_res)
            self.add_segments(sub_res)
            self.add_libraries(sub_res)
            self.add_load_commands(sub_res)
            self.add_code_signing_info(sub_res)

            self.check_symbols(sub_res)
            self.check_build_info(sub_res)

            self.file_res.add_section(sub_res)
        return
