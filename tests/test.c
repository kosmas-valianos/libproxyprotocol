/*
 * libproxyprotocol is an ANSI C library to parse and create PROXY protocol v1 and v2 headers
 * Copyright (C) 2022  Kosmas Valianos (kosmas.valianos@gmail.com)
 *
 * The libproxyprotocol library is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * The libproxyprotocol library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
    #include <ws2tcpip.h>
    #pragma comment(lib, "ws2_32.lib")
#else
    #include <sys/types.h>
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <arpa/inet.h>
#endif

#include "../src/proxy_protocol.h"

#define NUM_ELEMS(array) (uint32_t)(sizeof(array) / sizeof(array[0]))

/* Type-Length-Value (TLV vectors) */
/* They need to be defined, for tests purposes, as the API does not expose them */
#define PP2_TYPE_ALPN           0x01
#define PP2_TYPE_AUTHORITY      0x02
#define PP2_TYPE_CRC32C         0x03
#define PP2_TYPE_NOOP           0x04
#define PP2_TYPE_UNIQUE_ID      0x05
#define PP2_TYPE_SSL            0x20
#define PP2_SUBTYPE_SSL_VERSION     0x21
#define PP2_SUBTYPE_SSL_CN          0x22
#define PP2_SUBTYPE_SSL_CIPHER      0x23
#define PP2_SUBTYPE_SSL_SIG_ALG     0x24
#define PP2_SUBTYPE_SSL_KEY_ALG     0x25
#define PP2_SUBTYPE_SSL_GROUP       0x26
#define PP2_SUBTYPE_SSL_SIG_SCHEME  0x27
#define PP2_SUBTYPE_SSL_CLIENT_CERT 0x28
#define PP2_TYPE_NETNS          0x30
/* Custom TLVs */
#define PP2_TYPE_AWS            0xEA
#define PP2_TYPE_AZURE          0xEE

/* PP2_TYPE_AWS subtypes */
#define PP2_SUBTYPE_AWS_VPCE_ID 0x01

/* PP2_TYPE_AZURE subtypes */
#define PP2_SUBTYPE_AZURE_PRIVATEENDPOINT_LINKID 0x01

typedef struct
{
    uint8_t  type;
    uint8_t  subtype;
    uint16_t value_len;
    const uint8_t *value;
} test_tlv_t;

typedef struct
{
    const char    *name;
    uint8_t        version;
    uint8_t        create_healthcheck;
    pp_info_t      pp_info_in;
    const uint8_t *raw_bytes_in;
    uint32_t       raw_bytes_in_length;
    int32_t        error_expected; /* error parameter of pp_create_hdr() */
    int32_t        rc_expected;
    pp_info_t      pp_info_out_expected;
    test_tlv_t     add_tlvs[10];
    test_tlv_t     expected_tlvs[10];
} test_t;

uint8_t pp2_hdr_vpce[] = {
            0x0d, 0x0a, 0x0d, 0x0a, /* Start of v2 signature */
            0x00, 0x0d, 0x0a, 0x51,
            0x55, 0x49, 0x54, 0x0a, /* End of v2 signature */
            0x21, 0x11, 0x00, 0x40, /* ver_cmd, fam and len */
            0xc0, 0xa8, 0x0a, 0x64, /* Source IP */
            0xc0, 0xa8, 0x0b, 0x5a, /* Destination IP */
            0xa5, 0x5c, 0x1f, 0x90, /* Source port, Destination port */
            0x03, 0x00, 0x04, 0xf8, /* CRC32C TLV start */
            0x86, 0x18, 0xe5, 0xea, /* CRC32C TLV end, AWS VPCE ID TLV start */
            0x00, 0x17, 0x01, 0x76,
            0x70, 0x63, 0x65, 0x2d,
            0x32, 0x33, 0x64, 0x38,
            0x65, 0x7a, 0x6a, 0x6b,
            0x33, 0x38, 0x62, 0x63,
            0x68, 0x69, 0x6c, 0x6d,
            0x34, 0x04, 0x00, 0x10, /* AWS VPCE ID TLV end, NOOP TLV start */
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, /* NOOP TLV end */
};

/* Self-signed EC (prime256v1) X.509 DER certificate, CN=test */
uint8_t test_client_cert_der[] = {
    0x30, 0x82, 0x01, 0x72, 0x30, 0x82, 0x01, 0x19, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x14, 0x27, 0xd1, 0xb7, 0x26, 0x8d, 0xd6, 0x95, 0x5b, 0xda,
    0xe3, 0x58, 0x8d, 0x19, 0xbe, 0x88, 0x84, 0x32, 0xcc, 0x62, 0xea, 0x30,
    0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04,
    0x74, 0x65, 0x73, 0x74, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x33,
    0x31, 0x31, 0x31, 0x34, 0x34, 0x36, 0x34, 0x39, 0x5a, 0x17, 0x0d, 0x33,
    0x36, 0x30, 0x33, 0x30, 0x38, 0x31, 0x34, 0x34, 0x36, 0x34, 0x39, 0x5a,
    0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
    0x04, 0x74, 0x65, 0x73, 0x74, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x88, 0x7b, 0xd1, 0x60,
    0x92, 0x37, 0x00, 0x86, 0x8c, 0x3d, 0x06, 0x42, 0xf4, 0x1b, 0x9f, 0x27,
    0x9e, 0xca, 0x74, 0xc5, 0xdb, 0xfd, 0x6f, 0x82, 0x39, 0x61, 0x70, 0xb9,
    0x0b, 0xe8, 0x14, 0x07, 0xc6, 0x30, 0xea, 0xd8, 0xbb, 0x01, 0x05, 0x5f,
    0x07, 0x6a, 0xe8, 0x1f, 0x2c, 0x4b, 0x43, 0x8f, 0x4d, 0x87, 0xa1, 0xad,
    0xc6, 0x19, 0x05, 0xae, 0x2b, 0x09, 0x60, 0x55, 0x00, 0x4a, 0xe7, 0xb4,
    0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04,
    0x16, 0x04, 0x14, 0xf9, 0x84, 0xb4, 0x02, 0xba, 0x3c, 0xa8, 0xa9, 0x19,
    0x86, 0x9e, 0x3c, 0xe6, 0x77, 0x79, 0x39, 0x9a, 0x7f, 0x1e, 0x53, 0x30,
    0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14,
    0xf9, 0x84, 0xb4, 0x02, 0xba, 0x3c, 0xa8, 0xa9, 0x19, 0x86, 0x9e, 0x3c,
    0xe6, 0x77, 0x79, 0x39, 0x9a, 0x7f, 0x1e, 0x53, 0x30, 0x0f, 0x06, 0x03,
    0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01,
    0xff, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03,
    0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x2a, 0x7e, 0xf8, 0xf6,
    0x4c, 0x99, 0x27, 0x70, 0x24, 0x9b, 0x51, 0x8f, 0x29, 0x23, 0x9b, 0x41,
    0x01, 0x93, 0x0f, 0x77, 0x84, 0xba, 0x08, 0x34, 0xee, 0x23, 0xa6, 0xaf,
    0xe5, 0xdc, 0x7d, 0xf3, 0x02, 0x20, 0x53, 0xf2, 0x42, 0xd6, 0xab, 0xca,
    0x9a, 0x66, 0xfe, 0x3e, 0x49, 0x77, 0xf6, 0xe4, 0xea, 0xcb, 0xff, 0xde,
    0x1e, 0xf7, 0x2b, 0x97, 0x40, 0x99, 0xde, 0x2e, 0x9b, 0x15, 0x5c, 0x87,
    0xb7, 0x7c
};

uint8_t pp2_hdr_ssl[] = {
            0x0d, 0x0a, 0x0d, 0x0a, /* Start of v2 signature */
            0x00, 0x0d, 0x0a, 0x51,
            0x55, 0x49, 0x54, 0x0a, /* End of v2 signature */
            0x21, 0x11, 0x00, 0x64, /* ver_cmd, fam and len */
            0xc0, 0xa8, 0x0a, 0x64, /* Source IP */
            0xc0, 0xa8, 0x0b, 0x5a, /* Destination IP */
            0xa5, 0x5c, 0x1f, 0x90, /* Source port, Destination port */
            0x20, 0x00, 0x4e, 0x07, /* PP2_TYPE_SSL begin */
            0x00, 0x00, 0x00, 0x00,
            0x21, 0x00, 0x07, 0x54, /* PP2_SUBTYPE_SSL_VERSION begin */
            0x4c, 0x53, 0x76, 0x31,
            0x2e, 0x32, 0x22, 0x00, /* PP2_SUBTYPE_SSL_VERSION end, PP2_SUBTYPE_SSL_CN begin */
            0x0b, 0x65, 0x78, 0x61,
            0x6d, 0x70, 0x6c, 0x65,
            0x2e, 0x63, 0x6f, 0x6d, /* PP2_SUBTYPE_SSL_CN end */
            0x23, 0x00, 0x1b, 0x45, /* PP2_SUBTYPE_SSL_CIPHER begin */
            0x43, 0x44, 0x48, 0x45,
            0x2d, 0x52, 0x53, 0x41,
            0x2d, 0x41, 0x45, 0x53,
            0x31, 0x32, 0x38, 0x2d,
            0x47, 0x43, 0x4d, 0x2d,
            0x53, 0x48, 0x41, 0x32,
            0x35, 0x36, 0x24, 0x00, /* PP2_SUBTYPE_SSL_CIPHER end, PP2_SUBTYPE_SSL_SIG_ALG begin */
            0x06, 0x53, 0x48, 0x41,
            0x32, 0x35, 0x36, 0x25, /* PP2_SUBTYPE_SSL_SIG_ALG end, PP2_SUBTYPE_SSL_KEY_ALG begin */
            0x00, 0x07, 0x52, 0x53,
            0x41, 0x32, 0x30, 0x34,
            0x38, 0x04, 0x00, 0x04, /* PP2_SUBTYPE_SSL_KEY_ALG end, PP2_SUBTYPE_SSL_VERSION end, PP2_TYPE_NOOP begin */
            0x00, 0x00, 0x00, 0x00  /* PP2_TYPE_NOOP end */
};

static const uint32_t test_azure_linkid = 5678;

/* v2 header with TLV length 0xFFFD (65533) causing uint16_t overflow in TLV offset calculation */
uint8_t pp2_hdr_tlv_overflow[] = {
            0x0d, 0x0a, 0x0d, 0x0a, /* Start of v2 signature */
            0x00, 0x0d, 0x0a, 0x51,
            0x55, 0x49, 0x54, 0x0a, /* End of v2 signature */
            0x21, 0x11, 0x00, 0x10, /* ver_cmd, fam and len (16) */
            0xc0, 0xa8, 0x0a, 0x64, /* Source IP */
            0xc0, 0xa8, 0x0b, 0x5a, /* Destination IP */
            0xa5, 0x5c, 0x1f, 0x90, /* Source port, Destination port */
            0x01, 0xff, 0xfd, 0x00, /* PP2_TYPE_ALPN TLV with length 0xFFFD, 1 byte value */
};

/* v2 header with PP2_TYPE_SSL TLV too short (length 2, needs at least 5) */
uint8_t pp2_hdr_ssl_too_short[] = {
            0x0d, 0x0a, 0x0d, 0x0a, /* Start of v2 signature */
            0x00, 0x0d, 0x0a, 0x51,
            0x55, 0x49, 0x54, 0x0a, /* End of v2 signature */
            0x21, 0x11, 0x00, 0x11, /* ver_cmd, fam and len (17) */
            0xc0, 0xa8, 0x0a, 0x64, /* Source IP */
            0xc0, 0xa8, 0x0b, 0x5a, /* Destination IP */
            0xa5, 0x5c, 0x1f, 0x90, /* Source port, Destination port */
            0x20, 0x00, 0x02,       /* PP2_TYPE_SSL TLV with length 2 */
            0x00, 0x00,             /* Truncated SSL data (too short) */
};

/* v2 header with PP2_TYPE_SSL sub-TLV trailing bytes (1 valid sub-TLV + 2 orphan bytes) */
uint8_t pp2_hdr_ssl_trailing_bytes[] = {
            0x0d, 0x0a, 0x0d, 0x0a, /* Start of v2 signature */
            0x00, 0x0d, 0x0a, 0x51,
            0x55, 0x49, 0x54, 0x0a, /* End of v2 signature */
            0x21, 0x11, 0x00, 0x1c, /* ver_cmd, fam and len (28) */
            0xc0, 0xa8, 0x0a, 0x64, /* Source IP */
            0xc0, 0xa8, 0x0b, 0x5a, /* Destination IP */
            0xa5, 0x5c, 0x1f, 0x90, /* Source port, Destination port */
            0x20, 0x00, 0x0d,       /* PP2_TYPE_SSL TLV with length 13 */
            0x01,                   /* client (PP2_CLIENT_SSL set) */
            0x00, 0x00, 0x00, 0x00, /* verify (0 = verified) */
            0x21, 0x00, 0x03,       /* PP2_SUBTYPE_SSL_VERSION, length 3 */
            0x31, 0x2e, 0x32,       /* "1.2" */
            0xff, 0xff,             /* 2 trailing orphan bytes (not a valid sub-TLV header) */
};

/* v2 header whose last TLV is a US-ASCII NETNS TLV occupying the final byte of
 * the buffer (regression for the 1-byte OOB read while parsing US-ASCII TLVs) */
uint8_t pp2_hdr_usascii_tlv_at_end[] = {
            0x0d, 0x0a, 0x0d, 0x0a, /* Start of v2 signature */
            0x00, 0x0d, 0x0a, 0x51,
            0x55, 0x49, 0x54, 0x0a, /* End of v2 signature */
            0x21, 0x11, 0x00, 0x10, /* ver_cmd, fam and len (16) */
            0xc0, 0xa8, 0x0a, 0x64, /* Source IP */
            0xc0, 0xa8, 0x0b, 0x5a, /* Destination IP */
            0xa5, 0x5c, 0x1f, 0x90, /* Source port, Destination port */
            0x30, 0x00, 0x01,       /* PP2_TYPE_NETNS TLV with length 1 */
            0x41,                   /* "A" - last byte of the buffer */
};

/* v2 header with an Azure LINKID TLV. Azure sends the LINKID in little-endian */
static const uint32_t test_azure_linkid_le = 0x12345678;
uint8_t pp2_hdr_azure[] = {
            0x0d, 0x0a, 0x0d, 0x0a, /* Start of v2 signature */
            0x00, 0x0d, 0x0a, 0x51,
            0x55, 0x49, 0x54, 0x0a, /* End of v2 signature */
            0x21, 0x11, 0x00, 0x14, /* ver_cmd, fam and len (20) */
            0xc0, 0xa8, 0x0a, 0x64, /* Source IP */
            0xc0, 0xa8, 0x0b, 0x5a, /* Destination IP */
            0xa5, 0x5c, 0x1f, 0x90, /* Source port, Destination port */
            0xee, 0x00, 0x05, 0x01, /* PP2_TYPE_AZURE TLV, PP2_SUBTYPE_AZURE_PRIVATEENDPOINT_LINKID */
            0x78, 0x56, 0x34, 0x12, /* LINKID 0x12345678 */
};

/* Two PP2_TYPE_CRC32C TLVs, both valid: each one used to cost a pass over the whole header */
uint8_t pp_hdr_evil[] = {
    /* v2 signature */
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
    0x20, 0x00,                                 /* version 2, command LOCAL; family UNSPEC */
    0x00, 0x15,                                 /* 21 bytes follow */
    0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,   /* CRC32C TLV, value 0 */
    0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,   /* CRC32C TLV, value 0 */
    0x04, 0x00, 0x04, 0x8b, 0xcc, 0x2a, 0x23    /* NOOP TLV; its value makes the header's CRC32C 0 */
};

/* Builds a v2 header from ver_cmd, fam and the bytes behind the length field and parses it */
static int32_t parse_v2(uint8_t ver_cmd, uint8_t fam, const char *body, uint16_t body_len, pp_info_t *pp_info)
{
    uint8_t buffer[512];
    memcpy(buffer, "\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A", 12);
    buffer[12] = ver_cmd;
    buffer[13] = fam;
    buffer[14] = (uint8_t) (body_len >> 8);
    buffer[15] = (uint8_t) body_len;
    memcpy(buffer + 16, body, body_len);
    return pp_parse_hdr(buffer, 16U + body_len, pp_info);
}

static uint8_t pp_add_tlvs(pp_info_t *pp_info, const test_tlv_t (*add_tlvs)[10])
{
    uint8_t i;
    uint8_t rc = 1;
    uint32_t azure_linkid = 0;
    uint16_t ssl_cn_len = 0;
    uint16_t ssl_client_cert_len = 0;
    const uint8_t *ssl_cn = NULL;
    const uint8_t *ssl_client_cert = NULL;
    const char *ssl_version = NULL;
    const char *ssl_cipher = NULL;
    const char *ssl_sig_alg = NULL;
    const char *ssl_key_alg = NULL;
    const char *ssl_group = NULL;
    const char *ssl_sig_scheme = NULL;
    for (i = 0; i < NUM_ELEMS(*add_tlvs) && rc == 1; i++)
    {
        const test_tlv_t *test_tlv = &(*add_tlvs)[i];
        if (test_tlv->type)
        {
            switch (test_tlv->type)
            {
            case PP2_TYPE_ALPN:
                rc = pp_info_add_alpn(pp_info, test_tlv->value_len, test_tlv->value);
                break;
            case PP2_TYPE_AUTHORITY:
                rc = pp_info_add_authority(pp_info, test_tlv->value_len, test_tlv->value);
                break;
            case PP2_TYPE_UNIQUE_ID:
                rc = pp_info_add_unique_id(pp_info, test_tlv->value_len, test_tlv->value);
                break;
            case PP2_SUBTYPE_SSL_VERSION:
                ssl_version = (const char*) test_tlv->value;
                break;
            case PP2_SUBTYPE_SSL_CN:
                ssl_cn_len = test_tlv->value_len;
                ssl_cn = test_tlv->value;
                break;
            case PP2_SUBTYPE_SSL_CIPHER:
                ssl_cipher = (const char*) test_tlv->value;
                break;
            case PP2_SUBTYPE_SSL_SIG_ALG:
                ssl_sig_alg = (const char*) test_tlv->value;
                break;
            case PP2_SUBTYPE_SSL_KEY_ALG:
                ssl_key_alg = (const char*) test_tlv->value;
                break;
            case PP2_SUBTYPE_SSL_GROUP:
                ssl_group = (const char*) test_tlv->value;
                break;
            case PP2_SUBTYPE_SSL_SIG_SCHEME:
                ssl_sig_scheme = (const char*) test_tlv->value;
                break;
            case PP2_SUBTYPE_SSL_CLIENT_CERT:
                ssl_client_cert_len = test_tlv->value_len;
                ssl_client_cert = test_tlv->value;
                break;
            case PP2_TYPE_NETNS:
                rc = pp_info_add_netns(pp_info, (const char*) test_tlv->value);
                break;
            case PP2_TYPE_AWS:
                rc = pp_info_add_aws_vpce_id(pp_info, (const char*) test_tlv->value);
                break;
            case PP2_TYPE_AZURE:
                memcpy(&azure_linkid, (const uint32_t*) test_tlv->value, sizeof(uint32_t));
                rc = pp_info_add_azure_linkid(pp_info, azure_linkid);
                break;
            default:
                break;
            }
        }
    }

    if (!rc)
    {
        return rc;
    }

    if (pp_info->pp2_info.pp2_ssl_info.ssl)
    {
        rc = pp_info_add_ssl(pp_info, ssl_version, ssl_cipher, ssl_sig_alg, ssl_key_alg, ssl_group, ssl_sig_scheme, ssl_cn, ssl_cn_len, ssl_client_cert, ssl_client_cert_len);
    }

    return rc;
}

static uint8_t pp_verify_tlvs(const pp_info_t *pp_info, const test_tlv_t (*expected_tlvs)[10])
{
    uint8_t i;
    for (i = 0; i < NUM_ELEMS(*expected_tlvs); i++)
    {
        const test_tlv_t *test_tlv = &(*expected_tlvs)[i];
        if (test_tlv->type)
        {
            uint16_t tlv_value_len = 0;
            const uint8_t *tlv_value = NULL;
            switch (test_tlv->type)
            {
            case PP2_TYPE_ALPN:
                tlv_value = pp_info_get_alpn(pp_info, &tlv_value_len);
                break;
            case PP2_TYPE_AUTHORITY:
                tlv_value = pp_info_get_authority(pp_info, &tlv_value_len);
                break;
            case PP2_TYPE_CRC32C:
                tlv_value = pp_info_get_crc32c(pp_info, &tlv_value_len);
                break;
            case PP2_TYPE_NOOP:
                break;
            case PP2_TYPE_UNIQUE_ID:
                tlv_value = pp_info_get_unique_id(pp_info, &tlv_value_len);
                break;
            case PP2_SUBTYPE_SSL_VERSION:
                tlv_value = pp_info_get_ssl_version(pp_info, &tlv_value_len);
                break;
            case PP2_SUBTYPE_SSL_CN:
                tlv_value = pp_info_get_ssl_cn(pp_info, &tlv_value_len);
                break;
            case PP2_SUBTYPE_SSL_CIPHER:
                tlv_value = pp_info_get_ssl_cipher(pp_info, &tlv_value_len);
                break;
            case PP2_SUBTYPE_SSL_SIG_ALG:
                tlv_value = pp_info_get_ssl_sig_alg(pp_info, &tlv_value_len);
                break;
            case PP2_SUBTYPE_SSL_KEY_ALG:
                tlv_value = pp_info_get_ssl_key_alg(pp_info, &tlv_value_len);
                break;
            case PP2_SUBTYPE_SSL_GROUP:
                tlv_value = pp_info_get_ssl_group(pp_info, &tlv_value_len);
                break;
            case PP2_SUBTYPE_SSL_SIG_SCHEME:
                tlv_value = pp_info_get_ssl_sig_scheme(pp_info, &tlv_value_len);
                break;
            case PP2_SUBTYPE_SSL_CLIENT_CERT:
                tlv_value = pp_info_get_ssl_client_cert(pp_info, &tlv_value_len);
                break;
            case PP2_TYPE_NETNS:
                tlv_value = pp_info_get_netns(pp_info, &tlv_value_len);
                break;
            case PP2_TYPE_AWS:
                tlv_value = pp_info_get_aws_vpce_id(pp_info, &tlv_value_len);
                break;
            case PP2_TYPE_AZURE:
            {
                uint32_t linkid_expected, linkid_got;
                tlv_value = pp_info_get_azure_linkid(pp_info, &tlv_value_len);
                if (!tlv_value || tlv_value_len != sizeof(uint32_t))
                {
                    return 0;
                }
                /* The LINKID is little-endian */
                linkid_got = (uint32_t) tlv_value[0] | (uint32_t) tlv_value[1] << 8
                    | (uint32_t) tlv_value[2] << 16 | (uint32_t) tlv_value[3] << 24;
                memcpy(&linkid_expected, test_tlv->value, sizeof(uint32_t));
                if (linkid_got != linkid_expected)
                {
                    return 0;
                }
                continue;
            }
            default:
                break;
            }
            if (!tlv_value || tlv_value_len != test_tlv->value_len || memcmp(tlv_value, test_tlv->value, tlv_value_len))
            {
                return 0;
            }
        }
    }
    return 1;
}

static uint8_t pp_info_equal(const pp_info_t *pp_info_a, const pp_info_t *pp_info_b)
{
    if (pp_info_a->address_family != pp_info_b->address_family)
    {
        return 0;
    }
    if (pp_info_a->transport_protocol != pp_info_b->transport_protocol)
    {
        return 0;
    }
    if (strcmp(pp_info_a->src_addr, pp_info_b->src_addr))
    {
        return 0;
    }
    if (strcmp(pp_info_a->dst_addr, pp_info_b->dst_addr))
    {
        return 0;
    }
    if (pp_info_a->src_port != pp_info_b->src_port)
    {
        return 0;
    }
    if (pp_info_a->dst_port != pp_info_b->dst_port)
    {
        return 0;
    }
    if (pp_info_a->pp2_info.local != pp_info_b->pp2_info.local)
    {
        return 0;
    }
    if (memcmp(&pp_info_a->pp2_info.pp2_ssl_info, &pp_info_b->pp2_info.pp2_ssl_info, sizeof(pp2_ssl_info_t)))
    {
        return 0;
    }
    if (pp_info_a->pp2_info.crc32c != pp_info_b->pp2_info.crc32c)
    {
        return 0;
    }
    return 1;
}

int main(void)
{
    /* Define tests */
    test_t tests[] = {
        {
            .name = "v1 PROXY protocol header: UNKNOWN - short",
            .raw_bytes_in = (const uint8_t*) "PROXY UNKNOWN\r\n",
            .raw_bytes_in_length = (uint32_t) strlen((const char*) tests[0].raw_bytes_in),
            .rc_expected = (int32_t) strlen((const char*) tests[0].raw_bytes_in),
        },
        {
            .name = "v1 PROXY protocol header: UNKNOWN - full",
            .raw_bytes_in = (const uint8_t*) "PROXY UNKNOWN ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\n",
            .raw_bytes_in_length = (uint32_t) strlen((const char*) tests[1].raw_bytes_in),
            .rc_expected = (int32_t) strlen((const char*) tests[1].raw_bytes_in),
        },
        {
            .name = "v2 PROXY protocol header: PROXY, TCP over IPv4. TLVs: PP2_TYPE_CRC32C, PP2_TYPE_AWS(PP2_SUBTYPE_AWS_VPCE_ID)",
            .raw_bytes_in = pp2_hdr_vpce,
            .raw_bytes_in_length = sizeof(pp2_hdr_vpce),
            .rc_expected = sizeof(pp2_hdr_vpce),
            .pp_info_out_expected = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "192.168.10.100",
                .dst_addr = "192.168.11.90",
                .src_port = 42332,
                .dst_port = 8080,
                .pp2_info = { .crc32c = 1 }
            },
            .expected_tlvs = {
                {
                    .type = PP2_TYPE_CRC32C,
                    .value_len = 4,
                    .value = (const uint8_t*) "\xf8\x86\x18\xe5"
                },
                {
                    .type = PP2_TYPE_AWS,
                    .subtype = PP2_SUBTYPE_AWS_VPCE_ID,
                    .value_len = 22,
                    .value = (const uint8_t*) "vpce-23d8ezjk38bchilm4"
                },
            },
        },
        {
            .name = "v2 PROXY protocol header: create and parse - PROXY, TCP over IPv4",
            .version = 2,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "10.10.1.100",
                .dst_addr = "10.10.2.100",
                .src_port = 51442,
                .dst_port = 80
            },
            .pp_info_out_expected = tests[3].pp_info_in,
        },
        {
            .name = "v1 PROXY protocol header: create and parse- TCP4",
            .version = 1,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "10.10.1.100",
                .dst_addr = "10.10.2.100",
                .src_port = 51442,
                .dst_port = 80
            },
            .pp_info_out_expected = tests[4].pp_info_in,
        },
        {
            .name = "v2 PROXY protocol header: create and parse - PROXY, UNIX stream",
            .version = 2,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_UNIX,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "/tmp/testsocket1.socket",
                .dst_addr = "/tmp/testsocket2.socket",
            },
            .pp_info_out_expected = tests[5].pp_info_in,
        },
        {
            .name = "v2 PROXY protocol header: create and parse - LOCAL, AF_UNSPEC",
            .version = 2,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_UNSPEC,
                .transport_protocol = TRANSPORT_PROTOCOL_UNSPEC,
                .pp2_info.local = 1
            },
            .pp_info_out_expected = tests[6].pp_info_in,
        },
        {
            .name = "v2 PROXY protocol header: create and parse - PROXY, TCP over IPv6",
            .version = 2,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET6,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "fd00:dead:beef::2",
                .dst_addr = "fd00:beef:dead::3",
                .src_port = 51442,
                .dst_port = 80
            },
            .pp_info_out_expected = tests[7].pp_info_in,
        },
        {
            .name = "v1 PROXY protocol header: create and parse - TCP6",
            .version = 1,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET6,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "fd00:dead:beef::2",
                .dst_addr = "fd00:beef:dead::3",
                .src_port = 51442,
                .dst_port = 80
            },
            .pp_info_out_expected = tests[8].pp_info_in,
        },
        {
            .name = "v2 PROXY protocol header: create and parse - PROXY, TCP over IPv4. Aligned, padded. TLVs: "
                    "PP2_TYPE_SSL, PP2_SUBTYPE_SSL_VERSION, PP2_SUBTYPE_SSL_CN, PP2_SUBTYPE_SSL_CIPHER,"
                    "PP2_SUBTYPE_SSL_SIG_ALG, PP2_SUBTYPE_SSL_KEY_ALG, PP2_TYPE_AWS(PP2_SUBTYPE_AWS_VPCE_ID), PP2_TYPE_CRC32C",
            .version = 2,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "192.168.10.100",
                .dst_addr = "192.168.11.90",
                .src_port = 42332,
                .dst_port = 8080,
                .pp2_info = {
                    .alignment_power = 2,
                    .pp2_ssl_info = {
                        .ssl = 1,
                        .cert_in_connection = 1,
                        .cert_in_session = 1,
                        .cert_verified = 1,
                    },
                    .crc32c = 1
                }
            },
            .add_tlvs = {
                {
                .type = PP2_SUBTYPE_SSL_VERSION,
                    .value_len = 7,
                    .value = (const uint8_t*) "TLSv1.2"
                },
                {
                    .type = PP2_SUBTYPE_SSL_CN,
                    .value_len = 18,
                    .value = (const uint8_t*) "proxy-protocol.com"
                },
                {
                    .type = PP2_SUBTYPE_SSL_CIPHER,
                    .value_len = 27,
                    .value = (const uint8_t*) "ECDHE-RSA-AES128-GCM-SHA256"
                },
                {
                    .type = PP2_SUBTYPE_SSL_SIG_ALG,
                    .value_len = 6,
                    .value = (const uint8_t*) "SHA256"
                },
                {
                    .type = PP2_SUBTYPE_SSL_KEY_ALG,
                    .value_len = 7,
                    .value = (const uint8_t*) "RSA2048"
                },
                {
                    .type = PP2_TYPE_AWS,
                    .subtype = PP2_SUBTYPE_AWS_VPCE_ID,
                    .value_len = 23,
                    .value = (const uint8_t*) "vpce-24d8ezjk38bchilm4m"
                },
                {
                    .type = PP2_TYPE_CRC32C,
                    .value_len = 4,
                    .value = (const uint8_t*) "\x4e\x86\x84\x43"
                },
            },
            .pp_info_out_expected = tests[9].pp_info_in,
        },
        {
            .name = "v2 PROXY protocol header: PROXY, TCP over IPv4. TLVs: "
                    "PP2_TYPE_SSL, PP2_SUBTYPE_SSL_VERSION, PP2_SUBTYPE_SSL_CN, PP2_SUBTYPE_SSL_CIPHER, PP2_SUBTYPE_SSL_SIG_ALG, PP2_SUBTYPE_SSL_KEY_ALG",
            .raw_bytes_in = pp2_hdr_ssl,
            .raw_bytes_in_length = sizeof(pp2_hdr_ssl),
            .rc_expected = sizeof(pp2_hdr_ssl),
            .pp_info_out_expected = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "192.168.10.100",
                .dst_addr = "192.168.11.90",
                .src_port = 42332,
                .dst_port = 8080,
                .pp2_info = {
                    .pp2_ssl_info = {
                        .ssl = 1,
                        .cert_in_connection = 1,
                        .cert_in_session = 1,
                        .cert_verified = 1
                    }
                }
            },
            .expected_tlvs = {
                {
                    .type = PP2_SUBTYPE_SSL_VERSION,
                    .value_len = 7,
                    .value = (const uint8_t*) "TLSv1.2"
                },
                {
                    .type = PP2_SUBTYPE_SSL_CN,
                    .value_len = 11,
                    .value = (const uint8_t*) "example.com"
                },
                {
                    .type = PP2_SUBTYPE_SSL_CIPHER,
                    .value_len = 27,
                    .value = (const uint8_t*) "ECDHE-RSA-AES128-GCM-SHA256"
                },
                {
                    .type = PP2_SUBTYPE_SSL_SIG_ALG,
                    .value_len = 6,
                    .value = (const uint8_t*) "SHA256"
                },
                {
                    .type = PP2_SUBTYPE_SSL_KEY_ALG,
                    .value_len = 7,
                    .value = (const uint8_t*) "RSA2048"
                },
            },
        },
        {
            .name = "v2 PROXY protocol header: create and parse - PROXY, TCP over IPv4. TLVs: "
                    "PP2_TYPE_SSL, PP2_SUBTYPE_SSL_VERSION, PP2_SUBTYPE_SSL_CN, PP2_SUBTYPE_SSL_CIPHER, "
                    "PP2_SUBTYPE_SSL_SIG_ALG, PP2_SUBTYPE_SSL_KEY_ALG, PP2_SUBTYPE_SSL_GROUP, "
                    "PP2_SUBTYPE_SSL_SIG_SCHEME, PP2_SUBTYPE_SSL_CLIENT_CERT",
            .version = 2,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "192.168.10.100",
                .dst_addr = "192.168.11.90",
                .src_port = 42332,
                .dst_port = 8080,
                .pp2_info = {
                    .pp2_ssl_info = {
                        .ssl = 1,
                        .cert_in_connection = 1,
                        .cert_in_session = 1,
                        .cert_verified = 1,
                    },
                    .crc32c = 1
                }
            },
            .add_tlvs = {
                {
                    .type = PP2_SUBTYPE_SSL_VERSION,
                    .value_len = 7,
                    .value = (const uint8_t*) "TLSv1.3"
                },
                {
                    .type = PP2_SUBTYPE_SSL_CN,
                    .value_len = 18,
                    .value = (const uint8_t*) "proxy-protocol.com"
                },
                {
                    .type = PP2_SUBTYPE_SSL_CIPHER,
                    .value_len = 22,
                    .value = (const uint8_t*) "TLS_AES_256_GCM_SHA384"
                },
                {
                    .type = PP2_SUBTYPE_SSL_SIG_ALG,
                    .value_len = 6,
                    .value = (const uint8_t*) "SHA384"
                },
                {
                    .type = PP2_SUBTYPE_SSL_KEY_ALG,
                    .value_len = 7,
                    .value = (const uint8_t*) "RSA4096"
                },
                {
                    .type = PP2_SUBTYPE_SSL_GROUP,
                    .value_len = 9,
                    .value = (const uint8_t*) "secp256r1"
                },
                {
                    .type = PP2_SUBTYPE_SSL_SIG_SCHEME,
                    .value_len = 19,
                    .value = (const uint8_t*) "rsa_pss_rsae_sha256"
                },
                {
                    .type = PP2_SUBTYPE_SSL_CLIENT_CERT,
                    .value_len = sizeof(test_client_cert_der),
                    .value = test_client_cert_der
                },
            },
            .pp_info_out_expected = tests[11].pp_info_in,
        },
        {
            .name = "v2 PROXY protocol header: create and parse - PROXY, TCP over IPv4. TLVs: "
                    "PP2_TYPE_ALPN, PP2_TYPE_AUTHORITY, PP2_TYPE_UNIQUE_ID, PP2_TYPE_NETNS, PP2_TYPE_AZURE",
            .version = 2,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "192.168.10.100",
                .dst_addr = "192.168.11.90",
                .src_port = 42332,
                .dst_port = 8080,
                .pp2_info = {
                    .crc32c = 1
                }
            },
            .add_tlvs = {
                {
                    .type = PP2_TYPE_ALPN,
                    .value_len = 3,
                    .value = (const uint8_t*) "\x02h2"
                },
                {
                    .type = PP2_TYPE_AUTHORITY,
                    .value_len = 18,
                    .value = (const uint8_t*) "proxy-protocol.dev"
                },
                {
                    .type = PP2_TYPE_UNIQUE_ID,
                    .value_len = 8,
                    .value = (const uint8_t*) "\x01\x02\x03\x04\x05\x06\x07\x08"
                },
                {
                    .type = PP2_TYPE_NETNS,
                    .value_len = 7,
                    .value = (const uint8_t*) "mynetns"
                },
                {
                    .type = PP2_TYPE_AZURE,
                    .value_len = 4,
                    .value = (const uint8_t*) &test_azure_linkid
                },
            },
            .pp_info_out_expected = tests[12].pp_info_in,
        },
        {
            .name = "v1 PROXY protocol header: create and parse - AF_UNSPEC",
            .version = 1,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_UNSPEC,
                .transport_protocol = TRANSPORT_PROTOCOL_UNSPEC,
            },
            .pp_info_out_expected = tests[13].pp_info_in,
        },
        {
            .name = "v2 PROXY protocol header: pp2_create_healthcheck_hdr() and parse - LOCAL, AF_UNSPEC",
            .create_healthcheck = 1,
            .pp_info_out_expected = {
                .address_family = ADDR_FAMILY_UNSPEC,
                .transport_protocol = TRANSPORT_PROTOCOL_UNSPEC,
                .pp2_info.local = 1
            },
        },
        {
            .name = "v1 PROXY protocol header: -ERR_PP1_TRANSPORT_FAMILY",
            .version = 1,
            .pp_info_in = {
                .transport_protocol = 3,
            },
            .error_expected = -ERR_PP1_TRANSPORT_FAMILY,
        },
        {
            .name = "v1 PROXY protocol header: -ERR_PP1_TRANSPORT_FAMILY",
            .version = 1,
            .pp_info_in = {
                .address_family = 3,
            },
            .error_expected = -ERR_PP1_TRANSPORT_FAMILY,
        },
        {
            .name = "v1 PROXY protocol header: -ERR_PP1_IPV4_SRC_IP",
            .version = 1,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "255.255.255.255.255",
            },
            .error_expected = -ERR_PP1_IPV4_SRC_IP,
        },
        {
            .name = "v1 PROXY protocol header: -ERR_PP1_IPV4_DST_IP",
            .version = 1,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "255.255.255.255",
                .dst_addr = "255.255.255.255.255",
            },
            .error_expected = -ERR_PP1_IPV4_DST_IP,
        },
        {
            .name = "v1 PROXY protocol header: -ERR_PP1_IPV6_SRC_IP",
            .version = 1,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET6,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            },
            .error_expected = -ERR_PP1_IPV6_SRC_IP,
        },
        {
            .name = "v1 PROXY protocol header: -ERR_PP1_IPV6_DST_IP",
            .version = 1,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET6,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                .dst_addr = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            },
            .error_expected = -ERR_PP1_IPV6_DST_IP,
        },
        {
            .name = "v2 PROXY protocol header: -ERR_PP2_CMD",
            .version = 2,
            .pp_info_in = {
                .pp2_info.local = 0,
            },
            .error_expected = -ERR_PP2_CMD,
        },
        {
            .name = "v2 PROXY protocol header: -ERR_PP2_ADDR_FAMILY",
            .version = 2,
            .pp_info_in = {
                .address_family = 4,
            },
            .error_expected = -ERR_PP2_ADDR_FAMILY,
        },
        {
            .name = "v2 PROXY protocol header: -ERR_PP2_TRANSPORT_PROTOCOL",
            .version = 2,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_UNSPEC,
                .pp2_info.local = 1,
                .transport_protocol = 4,
            },
            .error_expected = -ERR_PP2_TRANSPORT_PROTOCOL,
        },
        {
            .name = "v2 PROXY protocol header: -ERR_PP2_IPV4_SRC_IP",
            .version = 2,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "255.255.255.255.255",
            },
            .error_expected = -ERR_PP2_IPV4_SRC_IP,
        },
        {
            .name = "v2 PROXY protocol header: -ERR_PP2_IPV4_DST_IP",
            .version = 2,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "255.255.255.255",
                .dst_addr = "255.255.255.255.255",
            },
            .error_expected = -ERR_PP2_IPV4_DST_IP,
        },
        {
            .name = "v2 PROXY protocol header: -ERR_PP2_IPV6_SRC_IP",
            .version = 2,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET6,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            },
            .error_expected = -ERR_PP2_IPV6_SRC_IP,
        },
        {
            .name = "v2 PROXY protocol header: -ERR_PP2_IPV6_DST_IP",
            .version = 2,
            .pp_info_in = {
                .address_family = ADDR_FAMILY_INET6,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                .dst_addr = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            },
            .error_expected = -ERR_PP2_IPV6_DST_IP,
        },
        {
            .name = "v2 PROXY protocol header: -ERR_PP2_TLV_LENGTH (TLV length overflow)",
            .raw_bytes_in = pp2_hdr_tlv_overflow,
            .raw_bytes_in_length = sizeof(pp2_hdr_tlv_overflow),
            .rc_expected = -ERR_PP2_TLV_LENGTH,
            .pp_info_out_expected = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "192.168.10.100",
                .dst_addr = "192.168.11.90",
                .src_port = 42332,
                .dst_port = 8080,
            },
        },
        {
            .name = "v2 PROXY protocol header: -ERR_PP2_TYPE_SSL (SSL TLV too short)",
            .raw_bytes_in = pp2_hdr_ssl_too_short,
            .raw_bytes_in_length = sizeof(pp2_hdr_ssl_too_short),
            .rc_expected = -ERR_PP2_TYPE_SSL,
            .pp_info_out_expected = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "192.168.10.100",
                .dst_addr = "192.168.11.90",
                .src_port = 42332,
                .dst_port = 8080,
            },
        },
        {
            .name = "v2 PROXY protocol header: -ERR_PP2_TYPE_SSL (SSL sub-TLV trailing bytes)",
            .raw_bytes_in = pp2_hdr_ssl_trailing_bytes,
            .raw_bytes_in_length = sizeof(pp2_hdr_ssl_trailing_bytes),
            .rc_expected = -ERR_PP2_TYPE_SSL,
            .pp_info_out_expected = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "192.168.10.100",
                .dst_addr = "192.168.11.90",
                .src_port = 42332,
                .dst_port = 8080,
                .pp2_info = {
                    .pp2_ssl_info = {
                        .ssl = 1,
                    },
                },
            },
        },
        {
            .name = "v1 PROXY protocol header: -ERR_PP1_TRANSPORT_FAMILY (invalid family, 15-byte header)",
            .raw_bytes_in = (const uint8_t*) "PROXY XXXXXXX\r\n",
            .raw_bytes_in_length = 15,
            .rc_expected = -ERR_PP1_TRANSPORT_FAMILY,
        },
        {
            .name = "v1 PROXY protocol header: -ERR_PP1_CRLF (buffer >= 108 bytes, no CRLF)",
            .raw_bytes_in = (const uint8_t*)
                            "PROXY TCP4 255.255.255.255 255.255.255.255 65535 65535 "  /* 55 */
                            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",    /* 53, total 108 */
            .raw_bytes_in_length = 108,
            .rc_expected = -ERR_PP1_CRLF,
        },
        {
            .name = "v1 PROXY protocol header: -ERR_PP1_SRC_PORT (+ prefix)",
            .raw_bytes_in = (const uint8_t*) "PROXY TCP4 1.2.3.4 5.6.7.8 +80 443\r\n",
            .raw_bytes_in_length = 36,
            .rc_expected = -ERR_PP1_SRC_PORT,
            .pp_info_out_expected = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "1.2.3.4",
                .dst_addr = "5.6.7.8",
            },
        },
        {
            .name = "v1 PROXY protocol header: -ERR_PP1_DST_PORT (trailing garbage)",
            .raw_bytes_in = (const uint8_t*) "PROXY TCP4 1.2.3.4 5.6.7.8 80 443a\r\n",
            .raw_bytes_in_length = 36,
            .rc_expected = -ERR_PP1_DST_PORT,
            .pp_info_out_expected = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "1.2.3.4",
                .dst_addr = "5.6.7.8",
                .src_port = 80,
            },
        },
        {
            .name = "v2 PROXY protocol header: US-ASCII TLV at end of buffer (no OOB read)",
            .raw_bytes_in = pp2_hdr_usascii_tlv_at_end,
            .raw_bytes_in_length = sizeof(pp2_hdr_usascii_tlv_at_end),
            .rc_expected = sizeof(pp2_hdr_usascii_tlv_at_end),
            .pp_info_out_expected = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "192.168.10.100",
                .dst_addr = "192.168.11.90",
                .src_port = 42332,
                .dst_port = 8080,
            },
            .expected_tlvs = {
                { .type = PP2_TYPE_NETNS, .value_len = 1, .value = (const uint8_t*) "A" },
            },
        },
        {
            .name = "v2 PROXY protocol header: PP2_TYPE_AZURE LINKID in little-endian",
            .raw_bytes_in = pp2_hdr_azure,
            .raw_bytes_in_length = sizeof(pp2_hdr_azure),
            .rc_expected = sizeof(pp2_hdr_azure),
            .pp_info_out_expected = {
                .address_family = ADDR_FAMILY_INET,
                .transport_protocol = TRANSPORT_PROTOCOL_STREAM,
                .src_addr = "192.168.10.100",
                .dst_addr = "192.168.11.90",
                .src_port = 42332,
                .dst_port = 8080,
            },
            .expected_tlvs = {
                { .type = PP2_TYPE_AZURE, .value_len = 4, .value = (const uint8_t*) &test_azure_linkid_le },
            },
        },
        {
            .name = "v2 PROXY protocol header: -ERR_PP2_TYPE_CRC32C (second CRC32C TLV)",
            .raw_bytes_in = pp_hdr_evil,
            .raw_bytes_in_length = sizeof(pp_hdr_evil),
            .rc_expected = -ERR_PP2_TYPE_CRC32C,
            .pp_info_out_expected = {
                .pp2_info = { .local = 1, .crc32c = 1 }
            },
        },
    };

    /* Run tests */
    uint32_t i;
    for (i = 0; i < NUM_ELEMS(tests); i++)
    {
        pp_info_t pp_info_out = { 0 };
        int32_t pp_parse_hdr_rc = 0;
        printf("Running test: %s...", tests[i].name);
        if (tests[i].raw_bytes_in)
        {
            uint8_t *buffer = malloc(tests[i].raw_bytes_in_length);
            if (!buffer)
            {
                printf("FAILED\n");
                pp_info_clear(&pp_info_out);
                return EXIT_FAILURE;
            }
            memcpy(buffer, tests[i].raw_bytes_in, tests[i].raw_bytes_in_length);
            pp_parse_hdr_rc = pp_parse_hdr(buffer, tests[i].raw_bytes_in_length, &pp_info_out);
            free(buffer);
        }
        else
        {
            uint16_t pp_hdr_len = 0;
            uint16_t alignment = (uint16_t)(1U << tests[i].pp_info_in.pp2_info.alignment_power);
            int32_t error = ERR_NULL;
            uint8_t *pp_hdr = NULL;

            if (tests[i].add_tlvs[0].type)
            {
                memcpy(tests[i].expected_tlvs, tests[i].add_tlvs, sizeof(tests[i].expected_tlvs));
                if (!pp_add_tlvs(&tests[i].pp_info_in, &tests[i].add_tlvs))
                {
                    printf("FAILED\n");
                    pp_info_clear(&pp_info_out);
                    return EXIT_FAILURE;
                }
            }

            if (tests[i].create_healthcheck)
            {
                pp_hdr = pp2_create_healthcheck_hdr(&pp_hdr_len, &error);
            }
            else
            {
                pp_hdr = pp_create_hdr(tests[i].version, &tests[i].pp_info_in, &pp_hdr_len, &error);
                pp_info_clear(&tests[i].pp_info_in);
            }
            if (tests[i].error_expected == ERR_NULL)
            {
                if (!pp_hdr
                    || error != ERR_NULL
                    || (alignment > 1 && pp_hdr_len % alignment))
                {
                    printf("FAILED\n");
                    pp_info_clear(&pp_info_out);
                    return EXIT_FAILURE;
                }
                tests[i].rc_expected = pp_hdr_len;
                pp_parse_hdr_rc = pp_parse_hdr(pp_hdr, pp_hdr_len, &pp_info_out);
            }
            else
            {
                if (pp_hdr || error != tests[i].error_expected)
                {
                    printf("FAILED\n");
                    pp_info_clear(&pp_info_out);
                    return EXIT_FAILURE;
                }
            }
            free(pp_hdr);
        }

        if (pp_parse_hdr_rc != tests[i].rc_expected
            || (pp_parse_hdr_rc && (!pp_info_equal(&pp_info_out, &tests[i].pp_info_out_expected) || !pp_verify_tlvs(&pp_info_out, &tests[i].expected_tlvs))))
        {
            printf("FAILED\n");
            pp_info_clear(&pp_info_out);
            return EXIT_FAILURE;
        }
        pp_info_clear(&pp_info_out);
        printf("PASSED\n");
    }

    /* Test pp_info_add_* validation failures */
    printf("Running test: pp_info_add_unique_id length > 128...");
    {
        pp_info_t pp_info = { 0 };
        uint8_t dummy = 0;
        if (pp_info_add_unique_id(&pp_info, 129, &dummy) != 0)
        {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
        pp_info_clear(&pp_info);
    }
    printf("PASSED\n");

    printf("Running test: pp_info_add_netns NULL...");
    {
        pp_info_t pp_info = { 0 };
        if (pp_info_add_netns(&pp_info, NULL) != 0)
        {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
        pp_info_clear(&pp_info);
    }
    printf("PASSED\n");

    printf("Running test: pp_info_add_ssl cert_verified without cert_in_*...");
    {
        pp_info_t pp_info = { 0 };
        pp_info.pp2_info.pp2_ssl_info.ssl = 1;
        pp_info.pp2_info.pp2_ssl_info.cert_verified = 1;
        if (pp_info_add_ssl(&pp_info, "TLSv1.3", NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL, 0) != 0)
        {
            printf("FAILED\n");
            pp_info_clear(&pp_info);
            return EXIT_FAILURE;
        }
        pp_info_clear(&pp_info);
    }
    printf("PASSED\n");

    printf("Running test: pp_info_add_aws_vpce_id NULL...");
    {
        pp_info_t pp_info = { 0 };
        if (pp_info_add_aws_vpce_id(&pp_info, NULL) != 0)
        {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
        pp_info_clear(&pp_info);
    }
    printf("PASSED\n");

    /* Test pp_strerror() */
    printf("Running test: pp_strerror()...");
    if (strcmp("No error", pp_strerror(ERR_NULL))
     || strcmp("v1 PROXY protocol header: invalid dst port", pp_strerror(-ERR_PP1_DST_PORT))
     || pp_strerror(-29) || pp_strerror(1))
    {
        printf("FAILED\n");
        return EXIT_FAILURE;
    }
    printf("PASSED\n");

    /* Regression: v1 create from a 45-char IPv4-mapped IPv6 address used to
     * overflow the line buffer; it must now succeed and round-trip */
    printf("Running test: v1 create with 45-char IPv4-mapped IPv6 addresses...");
    {
        const char *mixed_src = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";
        const char *mixed_dst = "1111:2222:3333:4444:5555:6666:127.0.0.1";
        /* RFC 5952 canonical forms the library must normalise the inputs to */
        const char *norm_src = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
        const char *norm_dst = "1111:2222:3333:4444:5555:6666:7f00:1";
        pp_info_t pp_info_in = { 0 };
        pp_info_t pp_info_out = { 0 };
        uint16_t pp_hdr_len = 0;
        int32_t error = ERR_NULL;
        uint8_t *pp_hdr = NULL;
        int32_t parse_rc;

        pp_info_in.address_family = ADDR_FAMILY_INET6;
        pp_info_in.transport_protocol = TRANSPORT_PROTOCOL_STREAM;
        strcpy(pp_info_in.src_addr, mixed_src);
        strcpy(pp_info_in.dst_addr, mixed_dst);
        pp_info_in.src_port = 65535;
        pp_info_in.dst_port = 65535;

        pp_hdr = pp_create_hdr(1, &pp_info_in, &pp_hdr_len, &error);
        if (!pp_hdr || error != ERR_NULL)
        {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
        parse_rc = pp_parse_hdr(pp_hdr, pp_hdr_len, &pp_info_out);
        if (parse_rc != pp_hdr_len
            || pp_info_out.address_family != ADDR_FAMILY_INET6
            || pp_info_out.src_port != 65535
            || pp_info_out.dst_port != 65535
            || strcmp(pp_info_out.src_addr, norm_src)
            || strcmp(pp_info_out.dst_addr, norm_dst))
        {
            printf("FAILED\n");
            pp_info_clear(&pp_info_out);
            free(pp_hdr);
            return EXIT_FAILURE;
        }
        pp_info_clear(&pp_info_out);
        free(pp_hdr);
    }
    printf("PASSED\n");

    /* The v1 line is built without sprintf(): check its exact bytes, including
     * the shortest and longest ports */
    printf("Running test: v1 create exact lines...");
    {
        static const struct
        {
            uint8_t     address_family;
            const char *src_addr;
            const char *dst_addr;
            uint16_t    src_port;
            uint16_t    dst_port;
            const char *line;
        } cases[] = {
            { ADDR_FAMILY_INET, "1.2.3.4", "255.255.255.255", 0, 65535, "PROXY TCP4 1.2.3.4 255.255.255.255 0 65535\r\n" },
            { ADDR_FAMILY_INET6, "fd00::2", "::1", 9, 10, "PROXY TCP6 fd00::2 ::1 9 10\r\n" },
        };
        size_t k;
        for (k = 0; k < NUM_ELEMS(cases); k++)
        {
            pp_info_t pp_info = { 0 };
            uint16_t pp_hdr_len = 0;
            int32_t error = ERR_NULL;
            uint8_t *pp_hdr;
            pp_info.address_family = cases[k].address_family;
            pp_info.transport_protocol = TRANSPORT_PROTOCOL_STREAM;
            strcpy(pp_info.src_addr, cases[k].src_addr);
            strcpy(pp_info.dst_addr, cases[k].dst_addr);
            pp_info.src_port = cases[k].src_port;
            pp_info.dst_port = cases[k].dst_port;
            pp_hdr = pp_create_hdr(1, &pp_info, &pp_hdr_len, &error);
            if (!pp_hdr || error != ERR_NULL || strlen(cases[k].line) != pp_hdr_len
                || memcmp(pp_hdr, cases[k].line, pp_hdr_len))
            {
                printf("FAILED\n");
                free(pp_hdr);
                return EXIT_FAILURE;
            }
            free(pp_hdr);
        }
    }
    printf("PASSED\n");

    /* Regression: alignment_power >= 16 used to make 1 << power overflow the
     * uint16_t alignment (division by zero / signed overflow). It must now be
     * rejected with -ERR_PP2_LENGTH instead of crashing. */
    printf("Running test: pp_create_hdr rejects oversized alignment_power...");
    {
        unsigned char powers[] = { 16, 31, 255 };
        size_t k;
        for (k = 0; k < NUM_ELEMS(powers); k++)
        {
            pp_info_t pp_info = { 0 };
            uint16_t pp_hdr_len = 0;
            int32_t error = ERR_NULL;
            uint8_t *pp_hdr;
            pp_info.address_family = ADDR_FAMILY_INET;
            pp_info.transport_protocol = TRANSPORT_PROTOCOL_STREAM;
            strcpy(pp_info.src_addr, "1.2.3.4");
            strcpy(pp_info.dst_addr, "5.6.7.8");
            pp_info.src_port = 80;
            pp_info.dst_port = 443;
            pp_info.pp2_info.alignment_power = powers[k];
            pp_hdr = pp_create_hdr(2, &pp_info, &pp_hdr_len, &error);
            if (pp_hdr || error != -ERR_PP2_LENGTH)
            {
                printf("FAILED\n");
                free(pp_hdr);
                pp_info_clear(&pp_info);
                return EXIT_FAILURE;
            }
            pp_info_clear(&pp_info);
        }
    }
    printf("PASSED\n");

    /* Regression: a large TLV makes the padded header length round up to the
     * next multiple of alignment, which can hit 65536 and wrap to 0 in the old
     * uint16_t computation -> undersized malloc + heap overflow on TLV copy.
     * Both a small alignment_power (next multiple just above UINT16_MAX) and
     * power 15 (header > 32768) reach the wrap. It must now be rejected. */
    printf("Running test: pp_create_hdr rejects alignment padding overflow...");
    {
        struct { uint16_t value_len; unsigned char power; } cases[] = {
            { 65504, 2 },
            { 40000, 15 }
        };
        size_t k;
        for (k = 0; k < sizeof(cases) / sizeof(cases[0]); k++)
        {
            pp_info_t pp_info = { 0 };
            uint16_t pp_hdr_len = 0;
            int32_t error = ERR_NULL;
            uint8_t *pp_hdr;
            uint8_t *host_name = malloc(cases[k].value_len);
            if (!host_name)
            {
                printf("FAILED\n");
                return EXIT_FAILURE;
            }
            memset(host_name, 'a', cases[k].value_len);
            pp_info.address_family = ADDR_FAMILY_INET;
            pp_info.transport_protocol = TRANSPORT_PROTOCOL_STREAM;
            strcpy(pp_info.src_addr, "1.2.3.4");
            strcpy(pp_info.dst_addr, "5.6.7.8");
            pp_info.src_port = 80;
            pp_info.dst_port = 443;
            pp_info.pp2_info.alignment_power = cases[k].power;
            if (!pp_info_add_authority(&pp_info, cases[k].value_len, host_name))
            {
                printf("FAILED\n");
                free(host_name);
                pp_info_clear(&pp_info);
                return EXIT_FAILURE;
            }
            free(host_name);
            pp_hdr = pp_create_hdr(2, &pp_info, &pp_hdr_len, &error);
            if (pp_hdr || error != -ERR_PP2_LENGTH)
            {
                printf("FAILED\n");
                free(pp_hdr);
                pp_info_clear(&pp_info);
                return EXIT_FAILURE;
            }
            pp_info_clear(&pp_info);
        }
    }
    printf("PASSED\n");

    /* F2: a TLV of 65533+ bytes used to wrap a uint16_t and be dropped or cut
     * while pp_create_hdr() reported success */
    printf("Running test: pp_create_hdr rejects a TLV that cannot fit...");
    {
        uint32_t value_len;
        static uint8_t alpn[65535];
        for (value_len = 65533; value_len <= 65535; value_len++)
        {
            pp_info_t pp_info = { 0 };
            uint16_t pp_hdr_len = 0;
            int32_t error = ERR_NULL;
            uint8_t *pp_hdr;
            pp_info.address_family = ADDR_FAMILY_INET;
            pp_info.transport_protocol = TRANSPORT_PROTOCOL_STREAM;
            strcpy(pp_info.src_addr, "1.2.3.4");
            strcpy(pp_info.dst_addr, "5.6.7.8");
            if (!pp_info_add_alpn(&pp_info, (uint16_t) value_len, alpn))
            {
                printf("FAILED\n");
                pp_info_clear(&pp_info);
                return EXIT_FAILURE;
            }
            pp_hdr = pp_create_hdr(2, &pp_info, &pp_hdr_len, &error);
            pp_info_clear(&pp_info);
            if (pp_hdr || error != -ERR_PP2_LENGTH)
            {
                printf("FAILED\n");
                free(pp_hdr);
                return EXIT_FAILURE;
            }
        }
    }
    printf("PASSED\n");

    /* N1: v1 lines the specification does not allow */
    printf("Running test: v1 parser strictness...");
    {
        static const struct { const char *line; int32_t rc; } cases[] = {
            { "PROXY TCP4 1.1.1.1 2.2.2.2 0 443\r\n", 34 },
            { "PROXY TCP4 1.1.1.1 2.2.2.2 \t80 \n443\r\n", -ERR_PP1_SRC_PORT },
            { "PROXY TCP4 1.1.1.1 2.2.2.2 -0 7\r\n", -ERR_PP1_SRC_PORT },
            { "PROXY TCP4 1.1.1.1 2.2.2.2 80 \v+7\r\n", -ERR_PP1_DST_PORT },
            { "PROXY TCP4 1.1.1.1 2.2.2.2 00080 443\r\n", -ERR_PP1_SRC_PORT },
            { "PROXY UNKNOWNjunk more junk\r\n", -ERR_PP1_TRANSPORT_FAMILY },
            { "PROXY TCP4 1.1.1.1 2.2.2.2 \r\n80 443\r\nGET / HTTP/1.1\r\n", -ERR_PP1_SRC_PORT },
        };
        size_t k;
        for (k = 0; k < NUM_ELEMS(cases); k++)
        {
            pp_info_t pp_info = { 0 };
            int32_t rc = pp_parse_hdr((const uint8_t*) cases[k].line, (uint32_t) strlen(cases[k].line), &pp_info);
            pp_info_clear(&pp_info);
            if (rc != cases[k].rc)
            {
                printf("FAILED\n");
                return EXIT_FAILURE;
            }
        }
    }
    printf("PASSED\n");

    /* N2: duplicate single-instance TLVs, trailing bytes, US-ASCII content,
     * unknown SSL sub-types and the family of a LOCAL header */
    printf("Running test: v2 parser strictness...");
    {
        static const struct { uint8_t ver_cmd; uint8_t fam; const char *body; uint16_t body_len; int32_t rc; } cases[] = {
            { 0x21, 0x00, "\x20\x00\x17\x07\x00\x00\x00\x00\x21\x00\x07TLSv1.3\x22\x00\x05" "admin" "\x20\x00\x05\x00\x00\x00\x00\x01", 34, -ERR_PP2_TYPE_SSL },
            { 0x21, 0x00, "\x02\x00\x01" "a" "\x02\x00\x01" "b", 8, -ERR_PP2_TLV_LENGTH },
            { 0x21, 0x00, "\x05\x00\x01" "a" "\x05\x00\x01" "b", 8, -ERR_PP2_TYPE_UNIQUE_ID },
            { 0x21, 0x00, "\xaa\xbb", 2, -ERR_PP2_TLV_LENGTH },
            { 0x21, 0x00, "\x30\x00\x09ns1\0\r\nevil", 12, -ERR_PP2_TLV_LENGTH },
            { 0x21, 0x00, "\x20\x00\x09\x00\x00\x00\x00\x01\x29\x00\x01x", 12, 28 },
            { 0x20, 0x50, "junk", 4, 20 },
            { 0x20, 0x0f, "", 0, 16 },
        };
        size_t k;
        for (k = 0; k < NUM_ELEMS(cases); k++)
        {
            pp_info_t pp_info = { 0 };
            int32_t rc = parse_v2(cases[k].ver_cmd, cases[k].fam, cases[k].body, cases[k].body_len, &pp_info);
            pp_info_clear(&pp_info);
            if (rc != cases[k].rc)
            {
                printf("FAILED\n");
                return EXIT_FAILURE;
            }
        }
    }
    printf("PASSED\n");

    /* F3: every TLV value is NUL terminated, not only the US-ASCII ones */
    printf("Running test: TLV values are NUL terminated...");
    {
        pp_info_t pp_info = { 0 };
        uint16_t length = 0;
        const uint8_t *authority;
        int32_t rc = parse_v2(0x20, 0x00, "\x02\x00\x0b" "example.com", 14, &pp_info);
        authority = pp_info_get_authority(&pp_info, &length);
        if (rc != 30 || !authority || length != 11 || authority[length] != '\0')
        {
            printf("FAILED\n");
            pp_info_clear(&pp_info);
            return EXIT_FAILURE;
        }
        pp_info_clear(&pp_info);
    }
    printf("PASSED\n");

    /* N3: the creator must not emit what its own parser rejects */
    printf("Running test: pp_info_add_* refuse what the parser rejects...");
    {
        pp_info_t pp_info = { 0 };
        uint8_t rc_aws = pp_info_add_aws_vpce_id(&pp_info, "");
        uint8_t rc_netns = pp_info_add_netns(&pp_info, "ns\n1");
        uint8_t rc_ssl;
        pp_info.pp2_info.pp2_ssl_info.ssl = 1;
        rc_ssl = pp_info_add_ssl(&pp_info, NULL, "c", NULL, NULL, NULL, NULL, NULL, 0, NULL, 0);
        pp_info_clear(&pp_info);
        if (rc_aws || rc_netns || rc_ssl)
        {
            printf("FAILED\n");
            return EXIT_FAILURE;
        }
    }
    printf("PASSED\n");

    printf("Running test: v2 create honours local with an address family...");
    {
        pp_info_t pp_info = { 0 };
        pp_info_t pp_info_out = { 0 };
        uint16_t pp_hdr_len = 0;
        int32_t error = ERR_NULL;
        int32_t rc;
        uint8_t *pp_hdr;
        pp_info.pp2_info.local = 1;
        pp_info.address_family = ADDR_FAMILY_INET;
        pp_info.transport_protocol = TRANSPORT_PROTOCOL_STREAM;
        strcpy(pp_info.src_addr, "10.0.0.1");
        strcpy(pp_info.dst_addr, "10.0.0.2");
        pp_hdr = pp_create_hdr(2, &pp_info, &pp_hdr_len, &error);
        if (!pp_hdr || pp_hdr[12] != 0x20)
        {
            printf("FAILED\n");
            free(pp_hdr);
            return EXIT_FAILURE;
        }
        rc = pp_parse_hdr(pp_hdr, pp_hdr_len, &pp_info_out);
        free(pp_hdr);
        if (rc != pp_hdr_len || !pp_info_equal(&pp_info, &pp_info_out))
        {
            printf("FAILED\n");
            pp_info_clear(&pp_info_out);
            return EXIT_FAILURE;
        }
        pp_info_clear(&pp_info_out);
    }
    printf("PASSED\n");

    /* N4: a parsed pp_info_t used to lose the SSL TLV and repeat the old
     * CRC32C when the header for the next hop was created from it */
    printf("Running test: v2 create the next hop's header from a parsed pp_info...");
    {
        pp_info_t hop1 = { 0 };
        pp_info_t hop2 = { 0 };
        pp_info_t hop3 = { 0 };
        uint16_t len1 = 0, len2 = 0, cn_len = 0;
        int32_t error = ERR_NULL;
        int32_t rc;
        uint8_t *hdr1, *hdr2;
        const uint8_t *cn;
        hop1.address_family = ADDR_FAMILY_INET;
        hop1.transport_protocol = TRANSPORT_PROTOCOL_STREAM;
        strcpy(hop1.src_addr, "10.0.0.1");
        strcpy(hop1.dst_addr, "10.0.0.2");
        hop1.pp2_info.crc32c = 1;
        hop1.pp2_info.pp2_ssl_info.ssl = 1;
        hop1.pp2_info.pp2_ssl_info.cert_in_connection = 1;
        hop1.pp2_info.pp2_ssl_info.cert_verified = 1;
        if (!pp_info_add_ssl(&hop1, "TLSv1.3", NULL, NULL, NULL, NULL, NULL, (const uint8_t*) "admin", 5, NULL, 0))
        {
            printf("FAILED\n");
            pp_info_clear(&hop1);
            return EXIT_FAILURE;
        }
        hdr1 = pp_create_hdr(2, &hop1, &len1, &error);
        rc = hdr1 ? pp_parse_hdr(hdr1, len1, &hop2) : 0;
        free(hdr1);
        hdr2 = rc > 0 ? pp_create_hdr(2, &hop2, &len2, &error) : NULL;
        rc = hdr2 ? pp_parse_hdr(hdr2, len2, &hop3) : 0;
        free(hdr2);
        cn = pp_info_get_ssl_cn(&hop3, &cn_len);
        if (rc <= 0 || !pp_info_equal(&hop1, &hop3) || !cn || cn_len != 5 || memcmp(cn, "admin", 5))
        {
            printf("FAILED\n");
            pp_info_clear(&hop1);
            pp_info_clear(&hop2);
            pp_info_clear(&hop3);
            return EXIT_FAILURE;
        }
        pp_info_clear(&hop1);
        pp_info_clear(&hop2);
        pp_info_clear(&hop3);
    }
    printf("PASSED\n");

    printf("All tests completed successfully\n");
    return EXIT_SUCCESS;
}
