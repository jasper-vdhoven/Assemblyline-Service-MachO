# Assemblyline Mach-O Service

This Assemblyline service statically analyses Mach-O binaries.
The service relies on [LIEF](https://github.com/lief-project/LIEF) for the actual parsing and
interpretation of the Mach-O binary. Additional analysis for the code signing information is done via custom code.

> This service was written before LIEF possessed the capabilities to parse
> the Code Directory blob.

# Parsed Elements

- Sections
- Segments
- Functions
- Code Directory + signing + entitlements + requirements
- Mach-O header
- Used libraries
- Load Commands
- Symbols
- Build Information
