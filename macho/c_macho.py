from dissect.cstruct import cstruct

macho_def = """

typedef struct {
	uint32_t magic;                                 /* magic number (CSMAGIC_CODEDIRECTORY) */
	uint32_t length;                                /* total length of CodeDirectory blob */
	uint32_t version;                               /* compatibility version */
	uint32_t flags;                                 /* setup and mode flags */
	uint32_t hashOffset;                            /* offset of hash slot element at index zero */
	uint32_t identOffset;                           /* offset of identifier string */
	uint32_t nSpecialSlots;                         /* number of special hash slots */
	uint32_t nCodeSlots;                            /* number of ordinary (code) hash slots */
	uint32_t codeLimit;                             /* limit to main image signature range */
	uint8_t hashSize;                               /* size of each hash in bytes */
	uint8_t hashType;                               /* type of hash (cdHashType* constants) */
	uint8_t platform;                               /* platform identifier; zero if not platform binary */
	uint8_t pageSize;                               /* log2(page size in bytes); 0 => infinite */
	uint32_t spare2;                                /* unused (must be zero) */
} CodeDirectory;

typedef struct {
    uint32_t runtime;
	uint32_t preEncryptOffset;
} PreEncryption;

typedef struct {
	uint32_t type;                                  /* type of entry */
	uint32_t offset;                                /* offset of entry */
} CS_BlobIndex;

typedef struct {
	uint32_t magic;                                 /* magic number */
	uint32_t length;                                /* total length of SuperBlob */
	uint32_t count;                                 /* number of index entries following */
	/*CS_BlobIndex index[length * 1];                  (count) entries */
} CS_SuperBlob;

typedef struct {
	uint32_t magic;                                 /* magic number */
	uint32_t length;                                /* total length of blob */
	char data[length-8];
} CS_GenericBlob;

typedef struct {
    uint32_t    magic;
    uint32_t    length;
    uint32_t    count;
    char        data[length-12];
} CS_RequirementsBlob;


typedef struct {
    uint32_t    magic;
    uint32_t    data_length;
    char        data[data_length-8];
} CS_Requirement;


typedef struct {
    uint32_t    data_length;
    char        data[data_length];
    //char        align_buf[8 - (data_length % 8)]; // calculate 8-bit alignment filler
} opIdent;

typedef struct {
    uint32_t    slot;
    uint32_t    data_length;
    char        data[data_length];
    uint32_t    unknown;
} opCertGeneric;

typedef struct {
    uint32_t    unknown1;
    uint32_t    certfield_length;
    char        certfield[certfield_length];
    uint32_t    unknown2;
    uint32_t    certvalue_length;
    char        certvalue[certvalue_length];
} opCertField;


enum CSSLOT : uint32_t {
    CSSLOT_CODEDIRECTORY                    = 0,/* slot index for CodeDirectory */
	CSSLOT_INFOSLOT                         = 1,
	CSSLOT_REQUIREMENTS                     = 2,
	CSSLOT_RESOURCEDIR                      = 3,
	CSSLOT_APPLICATION                      = 4,
	CSSLOT_ENTITLEMENTS                     = 5,
	CSSLOT_DER_ENTITLEMENTS                 = 7,
	CSSLOT_LAUNCH_CONSTRAINT_SELF           = 8,
	CSSLOT_LAUNCH_CONSTRAINT_PARENT         = 9,
	CSSLOT_LAUNCH_CONSTRAINT_RESPONSIBLE    = 10,
	CSSLOT_LIBRARY_CONSTRAINT               = 11,
};

enum ExprOp: uint32_t {
    opFalse                 = 0,  // unconditionally false
    opTrue                  = 1,  // unconditionally true
    opIdent                 = 2,  // match canonical code[string]
    opAppleAnchor           = 3,  // signed by Apple as Apple's product
    opAnchorHash            = 4,  // match anchor[cert hash]
    opInfoKeyValue          = 5,  // *legacy* - use opInfoKeyField [key;value]
    opAnd                   = 6,  // binary prefix expr AND expr [expr;expr]
    opOr                    = 7,  // binary prefix expr OR expr [expr;expr]
    opCDHash                = 8,  // match hash of CodeDirectory directly [cd hash]
    opNot                   = 9,  // logical inverse[expr]
    opInfoKeyField          = 10, // Info.plist key field[string; match suffix]
    opCertField             = 11, // Certificate field[cert index;field name; match suffix]
    opTrustedCert           = 12, // require trust settings to approve particular cert [cert index]
    opTrustedCerts          = 13, // require trust settings to approve the cert chain
    opCertGeneric           = 14, // Certificate component by OID [cert index;oid;match suffix]
    opAppleGenericAnchor    = 15, // signed by Apple in any capacity
    opEntitlementField      = 16, // entitlement dictionary field [string;match suffix]
    opCertPolicy            = 17, // Certificate policy by OID[cert index;oid;match suffix]
    opNamedAnchor           = 18, // named anchor type
    opNamedCode             = 19, // named subroutine
    opPlatform              = 20, // platform constraint [integer]
    opNotarized             = 21, // macOS 14: has a developer id+ ticket
};

"""

c_macho: cstruct = cstruct(endian=">").load(macho_def, align=True)
