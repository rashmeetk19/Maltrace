
import pefile
from pathlib import Path
from datetime import datetime, timezone


def analyze_pe(file_path: str) -> dict:
    """
    Perform static analysis of a Windows PE file.
    Never executes the submitted file.
    """

    path = Path(file_path)

    if not path.exists() or not path.is_file():
        raise FileNotFoundError("File does not exist.")

    if path.stat().st_size > 100 * 1024 * 1024:
        raise ValueError("File exceeds the 100 MB analysis limit.")

    try:
        pe = pefile.PE(
            str(path),
            fast_load=False
        )

        # Extract PE machine architecture
        machine = pe.FILE_HEADER.Machine

        machine_types = {
            0x014c: "x86 (32-bit)",
            0x8664: "x64 (64-bit)",
            0x01c0: "ARM",
            0xAA64: "ARM64"
        }

        # Extract compilation timestamp
        timestamp = pe.FILE_HEADER.TimeDateStamp

        try:
            compile_time = datetime.fromtimestamp(
                timestamp,
                tz=timezone.utc
            ).isoformat()
        except (ValueError, OverflowError, OSError):
            compile_time = None

        # Extract section information
        sections = []

        for section in pe.sections:
            name = section.Name.rstrip(b"\x00").decode(
                "ascii", errors="replace"
            )

            sections.append({
                "name": name,
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "entropy": round(section.get_entropy(), 3)
            })

        # Extract imported DLLs and functions
        imports = []

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode(
                    "utf-8", errors="replace"
                )

                functions = []

                for imported_function in entry.imports:
                    function_name = (
                        imported_function.name.decode(
                            "utf-8", errors="replace"
                        )
                        if imported_function.name
                        else f"Ordinal_{imported_function.ordinal}"
                    )

                    functions.append(function_name)

                imports.append({
                    "dll": dll_name,
                    "functions": functions
                })

        result = {
            "filename": path.name,
            "is_pe": True,
            "machine": machine_types.get(
                machine, f"Unknown ({hex(machine)})"
            ),
            "compile_timestamp_utc": compile_time,
            "entry_point": hex(
                pe.OPTIONAL_HEADER.AddressOfEntryPoint
            ),
            "image_base": hex(
                pe.OPTIONAL_HEADER.ImageBase
            ),
            "sections": sections,
            "imports": imports,
            "section_count": len(sections),
            "imported_dll_count": len(imports)
        }

        pe.close()
        return result

    except pefile.PEFormatError as error:
        return {
            "filename": path.name,
            "is_pe": False,
            "error": str(error)
        }
