from enum import NAMED_FLAGS, UNIQUE, Enum, Flag, verify


@verify(UNIQUE)
class CDHashTypes(Enum):
    SHA1 = 1
    SHA256 = 2
    SHA256Trunc = 3
    SHA384 = 4


@verify(NAMED_FLAGS)
class CDFlags(Flag):
    Valid = 0x1
    Adhoc = 0x2
    GetTaskAllow = 0x4
    Installer = 0x8
    ForcedLV = 0x10
    InvalidAllowed = 0x20
    Hard = 0x100
    Kill = 0x200
    CheckExpiration = 0x400
    Restrict = 0x800
    Enforcement = 0x1000
    RequireLV = 0x2000
    EntitlementsValidated = 0x4000
    NvramUnrestricted = 0x8000
    Runtime = 0x10000
    LinkerSigned = 0x20000
    AllowedMacho = (
        Adhoc
        | Hard
        | Kill
        | CheckExpiration
        | Restrict
        | Enforcement
        | RequireLV
        | Runtime
        | LinkerSigned
    )
    AdHocLinkerSigned = 0x20002
    ExecSetHard = 0x100000
    ExecSetKill = 0x200000
    ExecSetEnforcement = 0x400000
    ExecInheritSIP = 0x800000
    Killed = 0x1000000
    NoUntrustedHelpers = 0x200000
    DyldPlatform = NoUntrustedHelpers
    PlatformBinary = 0x4000000
    PlatformPath = 0x8000000
    Debugged = 0x10000000
    Signed = 0x20000000
    DevCode = 0x40000000
    DataVaultController = 0x80000000
    EntitlementFlags = (
        GetTaskAllow | Installer | DataVaultController | NvramUnrestricted
    )
