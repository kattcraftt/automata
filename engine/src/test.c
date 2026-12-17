/* automata - firmware analysis engine. MIT License, Copyright (c) 2026 Josh Harnet Ravago */
#define _GNU_SOURCE
#include "automata/automata.h"
#include "automata/sbom.h"
#include "automata/cve.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <zlib.h>
/* Small, checked-in binary fixtures used by the single engine test suite. */
/* Generated from real mkfs.jffs2 / mkfs.cramfs / ubinize output. */
static const uint8_t fx_jffs2_le[971] = {
    0x85,0x19,0x01,0xe0,0x2b,0x00,0x00,0x00,0xe6,0x6e,0x26,0x7d,0x01,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,0x03,0x04,0x00,0x00,
    0xb8,0x1b,0x28,0x80,0xff,0x83,0x66,0x55,0x62,0x69,0x6e,0xff,0x85,0x19,0x02,0xe0,
    0x44,0x00,0x00,0x00,0x1d,0xfb,0xf7,0x98,0x02,0x00,0x00,0x00,0x01,0x00,0x00,0x00,
    0xed,0x41,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,
    0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x89,0x91,0x3c,0x47,
    0x85,0x19,0x01,0xe0,0x2b,0x00,0x00,0x00,0xe6,0x6e,0x26,0x7d,0x01,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,0x03,0x04,0x00,0x00,
    0x46,0xc6,0xe5,0xb5,0xdb,0x85,0xf4,0xd1,0x65,0x74,0x63,0xff,0x85,0x19,0x02,0xe0,
    0x44,0x00,0x00,0x00,0x1d,0xfb,0xf7,0x98,0x03,0x00,0x00,0x00,0x01,0x00,0x00,0x00,
    0xed,0x41,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,
    0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x55,0x7d,0x8d,0x7a,
    0x85,0x19,0x01,0xe0,0x30,0x00,0x00,0x00,0x78,0xbe,0x3e,0xfa,0x02,0x00,0x00,0x00,
    0x02,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,0x08,0x08,0x00,0x00,
    0x94,0xa8,0x07,0x99,0x07,0x43,0x03,0xd1,0x62,0x6c,0x6f,0x62,0x2e,0x62,0x69,0x6e,
    0x85,0x19,0x02,0xe0,0x0c,0x01,0x00,0x00,0xf8,0xe1,0x95,0xc7,0x04,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00,0xa4,0x81,0x00,0x00,0x00,0x00,0x00,0x00,0xc8,0x00,0x00,0x00,
    0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,0x00,0x00,0x00,0x00,
    0xc8,0x00,0x00,0x00,0xc8,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x73,0x1b,0x4e,0x48,
    0xfe,0x23,0x9e,0x71,0x44,0x20,0x82,0x3c,0xfd,0xe6,0xf1,0xc2,0x6b,0x30,0xf9,0x0e,
    0xc7,0xdd,0x01,0xe4,0x88,0x75,0x34,0xa2,0x0f,0x0b,0x0d,0x04,0xc3,0x6e,0xd8,0x0e,
    0x71,0xe0,0xfd,0x77,0xb0,0x76,0x70,0xeb,0x94,0x0b,0xd5,0x33,0x5f,0x97,0x3d,0xaa,
    0xd8,0x61,0x9b,0x91,0xff,0xc9,0x11,0xf5,0x7c,0xce,0xd4,0x58,0xbb,0xbf,0x2c,0xe0,
    0x37,0x53,0xc9,0xbd,0xfa,0x0f,0xf0,0x16,0x9d,0xc9,0x57,0x56,0x74,0x06,0x66,0x76,
    0xcf,0xb0,0xb4,0xeb,0x89,0x02,0xc4,0x42,0x69,0xda,0x1c,0xf6,0xba,0x66,0xd3,0xf8,
    0xb6,0xd4,0xb1,0x00,0xa9,0xea,0x0e,0x75,0x5a,0x5c,0x2e,0x82,0x10,0x24,0x2a,0x08,
    0xe7,0x07,0x8f,0x7f,0x89,0x38,0x5e,0xb0,0x94,0x23,0x55,0x51,0x82,0x56,0x8b,0x96,
    0xe8,0xa4,0xfe,0xf2,0x3a,0x0c,0x9f,0xc5,0xaf,0xd7,0x60,0x84,0x37,0x81,0x6b,0xdd,
    0x0a,0x73,0x09,0xcb,0x4a,0x12,0x52,0xe4,0xda,0x70,0xe6,0x72,0x0f,0xca,0xa4,0xda,
    0x1e,0x98,0x40,0x6c,0x18,0x9c,0x24,0x27,0x9e,0x98,0x51,0xd5,0x81,0x42,0x04,0x13,
    0x6f,0xeb,0x57,0x13,0xc1,0x66,0xb1,0x32,0x69,0xdd,0x63,0xfc,0x35,0xc7,0x97,0xff,
    0x08,0xa6,0xcd,0x90,0x09,0x50,0x66,0xa7,0x45,0xad,0xdb,0x6d,0x85,0x19,0x01,0xe0,
    0x2a,0x00,0x00,0x00,0x83,0x09,0x9a,0xc5,0x02,0x00,0x00,0x00,0x03,0x00,0x00,0x00,
    0x05,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,0x02,0x0a,0x00,0x00,0x60,0x41,0xf3,0xc0,
    0x5f,0xc3,0x7b,0x47,0x73,0x68,0xff,0xff,0x85,0x19,0x02,0xe0,0x4c,0x00,0x00,0x00,
    0xf2,0xd3,0x43,0x5d,0x05,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0xff,0xa1,0x00,0x00,
    0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,
    0xea,0xf7,0xeb,0x6a,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0xa8,0x67,0xb9,0xc3,0x36,0xf3,0xb8,0x5f,0x2f,0x62,0x69,0x6e,
    0x2f,0x61,0x73,0x68,0x85,0x19,0x01,0xe0,0x2c,0x00,0x00,0x00,0x5f,0x56,0xf1,0xe0,
    0x03,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,
    0x04,0x08,0x00,0x00,0x11,0xdb,0x1c,0x09,0x70,0xba,0x4b,0x8b,0x6d,0x6f,0x74,0x64,
    0x85,0x19,0x02,0xe0,0x75,0x00,0x00,0x00,0xd9,0x64,0x60,0xd0,0x06,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00,0xa4,0x81,0x00,0x00,0x00,0x00,0x00,0x00,0xee,0x02,0x00,0x00,
    0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,0x00,0x00,0x00,0x00,
    0x31,0x00,0x00,0x00,0xee,0x02,0x00,0x00,0x06,0x00,0x00,0x00,0x9d,0x69,0x49,0x96,
    0xa8,0x10,0x06,0x30,0x78,0x5e,0x4a,0x2c,0x2d,0xc9,0xcf,0x4d,0x2c,0x49,0x54,0xc8,
    0x4a,0x4b,0x2b,0x36,0x52,0x28,0x49,0x2d,0x2e,0x51,0xc8,0xc9,0xcc,0x4b,0xe5,0x4a,
    0x1c,0x95,0x18,0x0d,0x92,0xe1,0x90,0x18,0x00,0x02,0x08,0x39,0x51,0x03,0x04,0x18,
    0x00,0x69,0xf7,0x0f,0x1e,0xff,0xff,0xff,0x85,0x19,0x01,0xe0,0x2e,0x00,0x00,0x00,
    0xd4,0x9e,0xf8,0x4a,0x03,0x00,0x00,0x00,0x05,0x00,0x00,0x00,0x07,0x00,0x00,0x00,
    0xea,0xf7,0xeb,0x6a,0x06,0x08,0x00,0x00,0x64,0xce,0xd8,0x96,0x37,0xc0,0xec,0xaa,
    0x70,0x61,0x73,0x73,0x77,0x64,0xff,0xff,0x85,0x19,0x02,0xe0,0x63,0x00,0x00,0x00,
    0x9a,0x6c,0x12,0xa5,0x07,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0xa4,0x81,0x00,0x00,
    0x00,0x00,0x00,0x00,0x1f,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,
    0xea,0xf7,0xeb,0x6a,0x00,0x00,0x00,0x00,0x1f,0x00,0x00,0x00,0x1f,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x6d,0x17,0x1f,0xf8,0x6c,0x05,0xd2,0x29,0x72,0x6f,0x6f,0x74,
    0x3a,0x78,0x3a,0x30,0x3a,0x30,0x3a,0x72,0x6f,0x6f,0x74,0x3a,0x2f,0x72,0x6f,0x6f,
    0x74,0x3a,0x2f,0x62,0x69,0x6e,0x2f,0x61,0x73,0x68,0x0a,
};
static const uint8_t fx_jffs2_be[971] = {
    0x19,0x85,0xe0,0x01,0x00,0x00,0x00,0x2b,0x3e,0x42,0x24,0x27,0x00,0x00,0x00,0x01,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x02,0x6a,0xeb,0xf7,0xea,0x03,0x04,0x00,0x00,
    0x91,0xd9,0x6e,0x40,0x55,0x66,0x83,0xff,0x62,0x69,0x6e,0xff,0x19,0x85,0xe0,0x02,
    0x00,0x00,0x00,0x44,0xa4,0xef,0x22,0x3e,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x01,
    0x00,0x00,0x41,0xed,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x6a,0xeb,0xf7,0xea,
    0x6a,0xeb,0xf7,0xea,0x6a,0xeb,0xf7,0xea,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x02,0x9b,0xff,0x6e,
    0x19,0x85,0xe0,0x01,0x00,0x00,0x00,0x2b,0x3e,0x42,0x24,0x27,0x00,0x00,0x00,0x01,
    0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x03,0x6a,0xeb,0xf7,0xea,0x03,0x04,0x00,0x00,
    0x5b,0x34,0xa3,0x86,0xd1,0xf4,0x85,0xdb,0x65,0x74,0x63,0xff,0x19,0x85,0xe0,0x02,
    0x00,0x00,0x00,0x44,0xa4,0xef,0x22,0x3e,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x01,
    0x00,0x00,0x41,0xed,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x6a,0xeb,0xf7,0xea,
    0x6a,0xeb,0xf7,0xea,0x6a,0xeb,0xf7,0xea,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xa1,0x0d,0xd7,0x22,
    0x19,0x85,0xe0,0x01,0x00,0x00,0x00,0x30,0xb4,0x27,0xed,0xcb,0x00,0x00,0x00,0x02,
    0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x04,0x6a,0xeb,0xf7,0xea,0x08,0x08,0x00,0x00,
    0xd9,0x39,0x06,0x51,0xd1,0x03,0x43,0x07,0x62,0x6c,0x6f,0x62,0x2e,0x62,0x69,0x6e,
    0x19,0x85,0xe0,0x02,0x00,0x00,0x01,0x0c,0xc5,0xf3,0xda,0xdd,0x00,0x00,0x00,0x04,
    0x00,0x00,0x00,0x01,0x00,0x00,0x81,0xa4,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xc8,
    0x6a,0xeb,0xf7,0xea,0x6a,0xeb,0xf7,0xea,0x6a,0xeb,0xf7,0xea,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0xc8,0x00,0x00,0x00,0xc8,0x00,0x00,0x00,0x00,0x48,0x4e,0x1b,0x73,
    0x75,0x38,0x36,0x4f,0x44,0x20,0x82,0x3c,0xfd,0xe6,0xf1,0xc2,0x6b,0x30,0xf9,0x0e,
    0xc7,0xdd,0x01,0xe4,0x88,0x75,0x34,0xa2,0x0f,0x0b,0x0d,0x04,0xc3,0x6e,0xd8,0x0e,
    0x71,0xe0,0xfd,0x77,0xb0,0x76,0x70,0xeb,0x94,0x0b,0xd5,0x33,0x5f,0x97,0x3d,0xaa,
    0xd8,0x61,0x9b,0x91,0xff,0xc9,0x11,0xf5,0x7c,0xce,0xd4,0x58,0xbb,0xbf,0x2c,0xe0,
    0x37,0x53,0xc9,0xbd,0xfa,0x0f,0xf0,0x16,0x9d,0xc9,0x57,0x56,0x74,0x06,0x66,0x76,
    0xcf,0xb0,0xb4,0xeb,0x89,0x02,0xc4,0x42,0x69,0xda,0x1c,0xf6,0xba,0x66,0xd3,0xf8,
    0xb6,0xd4,0xb1,0x00,0xa9,0xea,0x0e,0x75,0x5a,0x5c,0x2e,0x82,0x10,0x24,0x2a,0x08,
    0xe7,0x07,0x8f,0x7f,0x89,0x38,0x5e,0xb0,0x94,0x23,0x55,0x51,0x82,0x56,0x8b,0x96,
    0xe8,0xa4,0xfe,0xf2,0x3a,0x0c,0x9f,0xc5,0xaf,0xd7,0x60,0x84,0x37,0x81,0x6b,0xdd,
    0x0a,0x73,0x09,0xcb,0x4a,0x12,0x52,0xe4,0xda,0x70,0xe6,0x72,0x0f,0xca,0xa4,0xda,
    0x1e,0x98,0x40,0x6c,0x18,0x9c,0x24,0x27,0x9e,0x98,0x51,0xd5,0x81,0x42,0x04,0x13,
    0x6f,0xeb,0x57,0x13,0xc1,0x66,0xb1,0x32,0x69,0xdd,0x63,0xfc,0x35,0xc7,0x97,0xff,
    0x08,0xa6,0xcd,0x90,0x09,0x50,0x66,0xa7,0x45,0xad,0xdb,0x6d,0x19,0x85,0xe0,0x01,
    0x00,0x00,0x00,0x2a,0x49,0x45,0x14,0xb1,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x03,
    0x00,0x00,0x00,0x05,0x6a,0xeb,0xf7,0xea,0x02,0x0a,0x00,0x00,0x42,0x83,0x68,0x82,
    0x47,0x7b,0xc3,0x5f,0x73,0x68,0xff,0xff,0x19,0x85,0xe0,0x02,0x00,0x00,0x00,0x4c,
    0xaa,0x34,0xaa,0x0c,0x00,0x00,0x00,0x05,0x00,0x00,0x00,0x01,0x00,0x00,0xa1,0xff,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x6a,0xeb,0xf7,0xea,0x6a,0xeb,0xf7,0xea,
    0x6a,0xeb,0xf7,0xea,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08,
    0x00,0x00,0x00,0x00,0xc3,0xb9,0x67,0xa8,0x9a,0x89,0x5d,0x1d,0x2f,0x62,0x69,0x6e,
    0x2f,0x61,0x73,0x68,0x19,0x85,0xe0,0x01,0x00,0x00,0x00,0x2c,0xa0,0x26,0xb1,0x84,
    0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x06,0x6a,0xeb,0xf7,0xea,
    0x04,0x08,0x00,0x00,0xa6,0x4a,0x6e,0x3c,0x8b,0x4b,0xba,0x70,0x6d,0x6f,0x74,0x64,
    0x19,0x85,0xe0,0x02,0x00,0x00,0x00,0x75,0xf5,0x31,0x22,0x04,0x00,0x00,0x00,0x06,
    0x00,0x00,0x00,0x01,0x00,0x00,0x81,0xa4,0x00,0x00,0x00,0x00,0x00,0x00,0x02,0xee,
    0x6a,0xeb,0xf7,0xea,0x6a,0xeb,0xf7,0xea,0x6a,0xeb,0xf7,0xea,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x31,0x00,0x00,0x02,0xee,0x06,0x00,0x00,0x00,0x96,0x49,0x69,0x9d,
    0x36,0x3d,0x38,0x84,0x78,0x5e,0x4a,0x2c,0x2d,0xc9,0xcf,0x4d,0x2c,0x49,0x54,0xc8,
    0x4a,0x4b,0x2b,0x36,0x52,0x28,0x49,0x2d,0x2e,0x51,0xc8,0xc9,0xcc,0x4b,0xe5,0x4a,
    0x1c,0x95,0x18,0x0d,0x92,0xe1,0x90,0x18,0x00,0x02,0x08,0x39,0x51,0x03,0x04,0x18,
    0x00,0x69,0xf7,0x0f,0x1e,0xff,0xff,0xff,0x19,0x85,0xe0,0x01,0x00,0x00,0x00,0x2e,
    0x4e,0x28,0xd0,0xa8,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x05,0x00,0x00,0x00,0x07,
    0x6a,0xeb,0xf7,0xea,0x06,0x08,0x00,0x00,0xb9,0x02,0x1e,0xea,0xaa,0xec,0xc0,0x37,
    0x70,0x61,0x73,0x73,0x77,0x64,0xff,0xff,0x19,0x85,0xe0,0x02,0x00,0x00,0x00,0x63,
    0x01,0xe5,0x97,0x55,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x01,0x00,0x00,0x81,0xa4,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x1f,0x6a,0xeb,0xf7,0xea,0x6a,0xeb,0xf7,0xea,
    0x6a,0xeb,0xf7,0xea,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x1f,0x00,0x00,0x00,0x1f,
    0x00,0x00,0x00,0x00,0xf8,0x1f,0x17,0x6d,0x26,0x2f,0xde,0x84,0x72,0x6f,0x6f,0x74,
    0x3a,0x78,0x3a,0x30,0x3a,0x30,0x3a,0x72,0x6f,0x6f,0x74,0x3a,0x2f,0x72,0x6f,0x6f,
    0x74,0x3a,0x2f,0x62,0x69,0x6e,0x2f,0x61,0x73,0x68,0x0a,
};
static const uint8_t fx_jffs2_rtime[983] = {
    0x85,0x19,0x01,0xe0,0x2b,0x00,0x00,0x00,0xe6,0x6e,0x26,0x7d,0x01,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,0x03,0x04,0x00,0x00,
    0xb8,0x1b,0x28,0x80,0xff,0x83,0x66,0x55,0x62,0x69,0x6e,0xff,0x85,0x19,0x02,0xe0,
    0x44,0x00,0x00,0x00,0x1d,0xfb,0xf7,0x98,0x02,0x00,0x00,0x00,0x01,0x00,0x00,0x00,
    0xed,0x41,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,
    0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x89,0x91,0x3c,0x47,
    0x85,0x19,0x01,0xe0,0x2b,0x00,0x00,0x00,0xe6,0x6e,0x26,0x7d,0x01,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,0x03,0x04,0x00,0x00,
    0x46,0xc6,0xe5,0xb5,0xdb,0x85,0xf4,0xd1,0x65,0x74,0x63,0xff,0x85,0x19,0x02,0xe0,
    0x44,0x00,0x00,0x00,0x1d,0xfb,0xf7,0x98,0x03,0x00,0x00,0x00,0x01,0x00,0x00,0x00,
    0xed,0x41,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,
    0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x55,0x7d,0x8d,0x7a,
    0x85,0x19,0x01,0xe0,0x30,0x00,0x00,0x00,0x78,0xbe,0x3e,0xfa,0x02,0x00,0x00,0x00,
    0x02,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,0x08,0x08,0x00,0x00,
    0x94,0xa8,0x07,0x99,0x07,0x43,0x03,0xd1,0x62,0x6c,0x6f,0x62,0x2e,0x62,0x69,0x6e,
    0x85,0x19,0x02,0xe0,0x0c,0x01,0x00,0x00,0xf8,0xe1,0x95,0xc7,0x04,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00,0xa4,0x81,0x00,0x00,0x00,0x00,0x00,0x00,0xc8,0x00,0x00,0x00,
    0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,0x00,0x00,0x00,0x00,
    0xc8,0x00,0x00,0x00,0xc8,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x73,0x1b,0x4e,0x48,
    0xfe,0x23,0x9e,0x71,0x44,0x20,0x82,0x3c,0xfd,0xe6,0xf1,0xc2,0x6b,0x30,0xf9,0x0e,
    0xc7,0xdd,0x01,0xe4,0x88,0x75,0x34,0xa2,0x0f,0x0b,0x0d,0x04,0xc3,0x6e,0xd8,0x0e,
    0x71,0xe0,0xfd,0x77,0xb0,0x76,0x70,0xeb,0x94,0x0b,0xd5,0x33,0x5f,0x97,0x3d,0xaa,
    0xd8,0x61,0x9b,0x91,0xff,0xc9,0x11,0xf5,0x7c,0xce,0xd4,0x58,0xbb,0xbf,0x2c,0xe0,
    0x37,0x53,0xc9,0xbd,0xfa,0x0f,0xf0,0x16,0x9d,0xc9,0x57,0x56,0x74,0x06,0x66,0x76,
    0xcf,0xb0,0xb4,0xeb,0x89,0x02,0xc4,0x42,0x69,0xda,0x1c,0xf6,0xba,0x66,0xd3,0xf8,
    0xb6,0xd4,0xb1,0x00,0xa9,0xea,0x0e,0x75,0x5a,0x5c,0x2e,0x82,0x10,0x24,0x2a,0x08,
    0xe7,0x07,0x8f,0x7f,0x89,0x38,0x5e,0xb0,0x94,0x23,0x55,0x51,0x82,0x56,0x8b,0x96,
    0xe8,0xa4,0xfe,0xf2,0x3a,0x0c,0x9f,0xc5,0xaf,0xd7,0x60,0x84,0x37,0x81,0x6b,0xdd,
    0x0a,0x73,0x09,0xcb,0x4a,0x12,0x52,0xe4,0xda,0x70,0xe6,0x72,0x0f,0xca,0xa4,0xda,
    0x1e,0x98,0x40,0x6c,0x18,0x9c,0x24,0x27,0x9e,0x98,0x51,0xd5,0x81,0x42,0x04,0x13,
    0x6f,0xeb,0x57,0x13,0xc1,0x66,0xb1,0x32,0x69,0xdd,0x63,0xfc,0x35,0xc7,0x97,0xff,
    0x08,0xa6,0xcd,0x90,0x09,0x50,0x66,0xa7,0x45,0xad,0xdb,0x6d,0x85,0x19,0x01,0xe0,
    0x2a,0x00,0x00,0x00,0x83,0x09,0x9a,0xc5,0x02,0x00,0x00,0x00,0x03,0x00,0x00,0x00,
    0x05,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,0x02,0x0a,0x00,0x00,0x60,0x41,0xf3,0xc0,
    0x5f,0xc3,0x7b,0x47,0x73,0x68,0xff,0xff,0x85,0x19,0x02,0xe0,0x4c,0x00,0x00,0x00,
    0xf2,0xd3,0x43,0x5d,0x05,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0xff,0xa1,0x00,0x00,
    0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,
    0xea,0xf7,0xeb,0x6a,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0xa8,0x67,0xb9,0xc3,0x36,0xf3,0xb8,0x5f,0x2f,0x62,0x69,0x6e,
    0x2f,0x61,0x73,0x68,0x85,0x19,0x01,0xe0,0x2c,0x00,0x00,0x00,0x5f,0x56,0xf1,0xe0,
    0x03,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,
    0x04,0x08,0x00,0x00,0x11,0xdb,0x1c,0x09,0x70,0xba,0x4b,0x8b,0x6d,0x6f,0x74,0x64,
    0x85,0x19,0x02,0xe0,0x84,0x00,0x00,0x00,0x1b,0x15,0xba,0xee,0x06,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00,0xa4,0x81,0x00,0x00,0x00,0x00,0x00,0x00,0xee,0x02,0x00,0x00,
    0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,0x00,0x00,0x00,0x00,
    0x40,0x00,0x00,0x00,0xee,0x02,0x00,0x00,0x02,0x00,0x00,0x00,0xb2,0xe7,0x16,0x32,
    0x64,0x4a,0x8b,0x00,0x61,0x00,0x75,0x00,0x74,0x00,0x6f,0x00,0x6d,0x01,0x74,0x00,
    0x61,0x00,0x20,0x00,0x6a,0x00,0x66,0x00,0x66,0x00,0x73,0x00,0x32,0x00,0x20,0x00,
    0x74,0x00,0x65,0x00,0x73,0x00,0x74,0x00,0x20,0x00,0x6c,0x00,0x69,0x00,0x6e,0x00,
    0x65,0x00,0x0a,0xff,0x61,0x00,0x74,0x00,0x61,0x00,0x20,0x00,0x6a,0xff,0x74,0x00,
    0x65,0x00,0x73,0xcf,0x85,0x19,0x01,0xe0,0x2e,0x00,0x00,0x00,0xd4,0x9e,0xf8,0x4a,
    0x03,0x00,0x00,0x00,0x05,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,
    0x06,0x08,0x00,0x00,0x64,0xce,0xd8,0x96,0x37,0xc0,0xec,0xaa,0x70,0x61,0x73,0x73,
    0x77,0x64,0xff,0xff,0x85,0x19,0x02,0xe0,0x63,0x00,0x00,0x00,0x9a,0x6c,0x12,0xa5,
    0x07,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0xa4,0x81,0x00,0x00,0x00,0x00,0x00,0x00,
    0x1f,0x00,0x00,0x00,0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,0xea,0xf7,0xeb,0x6a,
    0x00,0x00,0x00,0x00,0x1f,0x00,0x00,0x00,0x1f,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x6d,0x17,0x1f,0xf8,0x6c,0x05,0xd2,0x29,0x72,0x6f,0x6f,0x74,0x3a,0x78,0x3a,0x30,
    0x3a,0x30,0x3a,0x72,0x6f,0x6f,0x74,0x3a,0x2f,0x72,0x6f,0x6f,0x74,0x3a,0x2f,0x62,
    0x69,0x6e,0x2f,0x61,0x73,0x68,0x0a,
};
static const uint8_t fx_cramfs[187] = {
    0x45,0x3d,0xcd,0x28,0x00,0x10,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x43,0x6f,0x6d,0x70,0x72,0x65,0x73,0x73,0x65,0x64,0x20,0x52,0x4f,0x4d,0x46,0x53,
    0xb2,0x43,0xac,0x7f,0x00,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x04,0x00,0x00,0x00,
    0x43,0x6f,0x6d,0x70,0x72,0x65,0x73,0x73,0x65,0x64,0x00,0x00,0x00,0x00,0x00,0x00,
    0xed,0x41,0x00,0x00,0x10,0x00,0x00,0x00,0xc0,0x04,0x00,0x00,0xed,0x41,0x00,0x00,
    0x24,0x00,0x00,0x00,0xc1,0x05,0x00,0x00,0x65,0x74,0x63,0x00,0xa4,0x81,0x00,0x00,
    0x04,0x01,0x00,0x00,0x01,0x08,0x00,0x00,0x6d,0x6f,0x74,0x64,0xa4,0x81,0x00,0x00,
    0x13,0x00,0x00,0x00,0xc2,0x09,0x00,0x00,0x70,0x61,0x73,0x73,0x77,0x64,0x00,0x00,
    0x9c,0x00,0x00,0x00,0x78,0x9c,0xcb,0x48,0xcd,0xc9,0xc9,0x57,0x48,0x2e,0x4a,0xcc,
    0x4d,0x2b,0xe6,0xca,0x18,0x99,0x1c,0x00,0x58,0x2c,0x5e,0x89,0xbb,0x00,0x00,0x00,
    0x78,0x9c,0x4b,0x2e,0x4a,0xcc,0x4d,0x2b,0x56,0x28,0x49,0x2d,0x2e,0x51,0x28,0x48,
    0x2c,0x2e,0x2e,0x4f,0xe1,0x02,0x00,0x49,0x86,0x07,0x19,
};
static const uint8_t fx_ubi_ec[64] = {0x55,0x42,0x49,0x23,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x10,0x00,0x35,0x42,0x00,0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x51,0x64,0x6b,0x9b};

#ifdef HAVE_BZIP2
#include <bzlib.h>
#endif
#ifdef HAVE_ZSTD
#include <zstd.h>
#endif
#ifdef HAVE_LZ4
#include <lz4frame.h>
#endif
#include <unistd.h>
#include <ftw.h>
#include <sys/stat.h>
#include <sqlite3.h>
#include <stdlib.h>

static int tests_run = 0;
static int tests_passed = 0;

#define RUN_TEST(fn) do { \
    tests_run++; \
    if (fn() == 0) { tests_passed++; } \
} while(0)

/* ── Entropy tests ── */
static int test_entropy_zeros(void) {
    uint8_t zeros[256] = {0};
    double e = entropy_calculate(zeros, 256);
    if (e != 0.0) {
        printf("FAIL: test_entropy_zeros (got %.4f, expected 0.0)\n", e);
        return 1;
    }
    printf("PASS: test_entropy_zeros\n");
    return 0;
}

static int test_entropy_uniform(void) {
    uint8_t all[256];
    for (int i = 0; i < 256; i++) all[i] = (uint8_t)i;
    double e = entropy_calculate(all, 256);
    if (e < 7.99) {
        printf("FAIL: test_entropy_uniform (got %.4f, expected ~8.0)\n", e);
        return 1;
    }
    printf("PASS: test_entropy_uniform\n");
    return 0;
}

static int test_entropy_histogram(void) {
    uint8_t data[] = {0, 0, 0, 1, 1, 2};
    size_t counts[256] = {0};
    entropy_byte_histogram(data, sizeof(data), counts);
    if (counts[0] != 3 || counts[1] != 2 || counts[2] != 1) {
        printf("FAIL: test_entropy_histogram\n");
        return 1;
    }
    printf("PASS: test_entropy_histogram\n");
    return 0;
}

/* ── String extraction tests ── */
static int test_string_extract(void) {
    uint8_t buf[] = "test1234\x00\x01hello_world\x02\x03" "ab";
    extracted_string_t strings[16];
    size_t count = 0;
    string_extract(buf, sizeof(buf) - 1, 4, strings, 16, &count);
    /* "test1234" (8 chars) and "hello_world" (11 chars) should match, "ab" (2 chars) too short */
    if (count < 2) {
        printf("FAIL: test_string_extract (found %zu, expected >= 2)\n", count);
        return 1;
    }
    printf("PASS: test_string_extract\n");
    return 0;
}

/* Build a minimal but valid 32-bit little-endian ARM ELF header. */
static void make_elf_header(uint8_t *p) {
    memset(p, 0, 64);
    p[0] = 0x7f; p[1] = 'E'; p[2] = 'L'; p[3] = 'F';
    p[4] = 1; p[5] = 1; p[6] = 1;       /* 32-bit, little endian, version 1 */
    p[16] = 2;                          /* ET_EXEC */
    p[18] = 40;                         /* EM_ARM */
    p[20] = 1;                          /* e_version */
    p[42] = 32;                         /* e_phentsize */
}

/* ── Identify (signature scan) tests ── */
static int test_identify_scan(void) {
    uint8_t buf[256] = {0};
    /* Valid gzip header at offset 10 (method 8, XFL 0, OS unix) */
    buf[10] = 0x1f; buf[11] = 0x8b; buf[12] = 0x08; buf[19] = 0x03;
    /* Valid ELF header at offset 30 */
    make_elf_header(buf + 30);
    /* U-Boot magic \x27\x05\x19\x56 at offset 100 */
    buf[100] = 0x27; buf[101] = 0x05; buf[102] = 0x19; buf[103] = 0x56;

    finding_t findings[32];
    size_t num_findings = 0;
    identify_scan(buf, sizeof(buf), findings, 32, &num_findings);

    int found_gzip = 0, found_elf = 0, found_uboot = 0;
    for (size_t i = 0; i < num_findings; i++) {
        if (findings[i].offset == 10 && findings[i].type == SIG_GZIP) found_gzip = 1;
        if (findings[i].offset == 30 && findings[i].type == SIG_ELF) found_elf = 1;
        if (findings[i].offset == 100 && findings[i].type == SIG_UBOOT) found_uboot = 1;
    }
    if (!found_gzip || !found_elf || !found_uboot) {
        printf("FAIL: test_identify_scan (gzip=%d elf=%d uboot=%d, %zu findings)\n",
               found_gzip, found_elf, found_uboot, num_findings);
        for (size_t i = 0; i < num_findings; i++)
            printf("  [%zu] offset=%zu label='%s' conf=%.2f\n", i, findings[i].offset, findings[i].label, findings[i].confidence);
        return 1;
    }
    printf("PASS: test_identify_scan\n");
    return 0;
}

/* Bare 2-3 byte magics in noise must not be reported: this is what produced
 * ~700 junk findings on a 33 MB firmware image. */
static int test_identify_rejects_noise(void) {
    uint8_t buf[512];
    memset(buf, 0xAA, sizeof(buf));
    buf[10] = 0x1f; buf[11] = 0x8b;                     /* gzip magic, bad header */
    buf[40] = 'M';  buf[41] = 'Z';                      /* MZ, no PE header */
    buf[80] = 0x85; buf[81] = 0x19;                     /* JFFS2 magic, bad node */
    buf[120] = 0x7f; buf[121] = 'E'; buf[122] = 'L'; buf[123] = 'F'; /* ELF magic only */
    buf[200] = 0x5d;                                    /* LZMA-ish props, bad header */

    finding_t findings[32];
    size_t n = 0;
    identify_scan(buf, sizeof(buf), findings, 32, &n);
    if (n != 0) {
        printf("FAIL: test_identify_rejects_noise (%zu bogus findings)\n", n);
        for (size_t i = 0; i < n; i++)
            printf("  offset=%zu label='%s' conf=%.2f\n", findings[i].offset, findings[i].label, findings[i].confidence);
        return 1;
    }
    printf("PASS: test_identify_rejects_noise\n");
    return 0;
}

static int test_identify_jffs2_crc(void) {
    uint8_t buf[64];
    memset(buf, 0xFF, sizeof(buf));
    uint8_t *n = buf + 8;
    n[0] = 0x85; n[1] = 0x19;                           /* magic (LE) */
    n[2] = 0x01; n[3] = 0xE0;                           /* nodetype 0xE001 dirent */
    n[4] = 0x0c; n[5] = 0; n[6] = 0; n[7] = 0;          /* totlen 12 */
    uint32_t crc = ~(uint32_t)crc32(0xFFFFFFFFUL, n, 8);
    n[8] = crc & 0xff; n[9] = (crc >> 8) & 0xff; n[10] = (crc >> 16) & 0xff; n[11] = (crc >> 24) & 0xff;

    finding_t f[8];
    size_t cnt = 0;
    identify_scan(buf, sizeof(buf), f, 8, &cnt);
    for (size_t i = 0; i < cnt; i++) {
        if (f[i].offset == 8 && f[i].type == SIG_JFFS2_LE && f[i].confidence >= 0.99f) {
            printf("PASS: test_identify_jffs2_crc\n");
            return 0;
        }
    }
    printf("FAIL: test_identify_jffs2_crc (%zu findings)\n", cnt);
    return 1;
}

static void make_squashfs_sb(uint8_t *p, uint64_t used) {
    memset(p, 0, 96);
    memcpy(p, "hsqs", 4);
    p[12] = 0x00; p[13] = 0x00; p[14] = 0x02; p[15] = 0x00;   /* block_size 131072 */
    p[20] = 4;                                                /* xz */
    p[22] = 17;                                               /* block_log */
    p[28] = 4;                                                /* major */
    for (int i = 0; i < 8; i++) p[40 + i] = (uint8_t)(used >> (8 * i));
}

static int test_squashfs_validation(void) {
    uint8_t buf[256] = {0};
    make_squashfs_sb(buf + 16, 200);
    size_t used = squashfs_superblock_size(buf, sizeof(buf), 16);
    if (used != 200) {
        printf("FAIL: test_squashfs_validation (valid superblock gave %zu)\n", used);
        return 1;
    }
    /* A bare magic string (e.g. in kernel code) must be rejected */
    uint8_t junk[256] = {0};
    memcpy(junk + 16, "hsqs", 4);
    if (squashfs_superblock_size(junk, sizeof(junk), 16) != 0) {
        printf("FAIL: test_squashfs_validation (bare magic accepted)\n");
        return 1;
    }
    /* bytes_used larger than the buffer must be rejected */
    make_squashfs_sb(buf + 16, 100000);
    if (squashfs_superblock_size(buf, sizeof(buf), 16) != 0) {
        printf("FAIL: test_squashfs_validation (oversized bytes_used accepted)\n");
        return 1;
    }
    printf("PASS: test_squashfs_validation\n");
    return 0;
}

static int test_elf_validation(void) {
    elf_info_t info;
    uint8_t fake[128];
    memset(fake, 0xAA, sizeof(fake));
    memcpy(fake, "\x7f" "ELF", 4);
    if (elf_parse_buf(fake, sizeof(fake), &info) == 0) {
        printf("FAIL: test_elf_validation (bare magic accepted)\n");
        return 1;
    }
    uint8_t good[128];
    memset(good, 0, sizeof(good));
    make_elf_header(good);
    if (elf_parse_buf(good, sizeof(good), &info) != 0 || info.e_machine != 40 ||
        strcmp(elf_arch_string(info.e_machine), "ARM") != 0) {
        printf("FAIL: test_elf_validation (valid ARM header rejected or misreported)\n");
        return 1;
    }
    printf("PASS: test_elf_validation\n");
    return 0;
}

static int test_extract_gzip_roundtrip(void) {
    const char *msg = "root:$1$abc$hash:0:0:root:/root:/bin/ash\nhello firmware\n";
    uint8_t gz[512];
    z_stream z;
    memset(&z, 0, sizeof(z));
    if (deflateInit2(&z, 9, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        printf("FAIL: test_extract_gzip_roundtrip (deflateInit2)\n");
        return 1;
    }
    z.next_in = (Bytef *)msg;
    z.avail_in = (uInt)strlen(msg);
    z.next_out = gz;
    z.avail_out = sizeof(gz);
    deflate(&z, Z_FINISH);
    size_t gz_len = sizeof(gz) - z.avail_out;
    deflateEnd(&z);

    uint8_t image[2048];
    memset(image, 0xAA, sizeof(image));
    memcpy(image + 300, gz, gz_len);

    char dir[] = "/tmp/automata_test_XXXXXX";
    if (mkdtemp(dir) == NULL) {
        printf("FAIL: test_extract_gzip_roundtrip (mkdtemp)\n");
        return 1;
    }
    extract_result_t res[8];
    size_t n = 0;
    extract_all(image, sizeof(image), dir, res, 8, &n);

    int ok = (n == 1 && res[0].offset == 300 && strcmp(res[0].type, "gzip") == 0 &&
              res[0].decompressed == strlen(msg));
    for (size_t i = 0; i < n; i++) unlink(res[i].path);
    rmdir(dir);
    if (!ok) {
        printf("FAIL: test_extract_gzip_roundtrip (n=%zu)\n", n);
        return 1;
    }
    printf("PASS: test_extract_gzip_roundtrip\n");
    return 0;
}

/* ── Secrets scan tests ── */
static int test_secrets_scan(void) {
    uint8_t buf[512] = {0};
    const char *key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n-----END RSA PRIVATE KEY-----\n";
    uint8_t buf2[512] = {0};
    memcpy(buf2 + 50, key, strlen(key));
    memcpy(buf, buf2, sizeof(buf) < sizeof(buf2) ? sizeof(buf) : sizeof(buf2));

    secret_finding_t findings[16];
    size_t num_findings = 0;
    secrets_scan(buf, sizeof(buf), findings, 16, &num_findings);

    if (num_findings < 1) {
        printf("FAIL: test_secrets_scan (found %zu, expected >= 1)\n", num_findings);
        return 1;
    }
    if (findings[0].offset != 50 || findings[0].type != PRIVATE_KEY) {
        printf("FAIL: test_secrets_scan (wrong offset or type)\n");
        return 1;
    }
    printf("PASS: test_secrets_scan\n");
    return 0;
}

/* ── Hash FNV-1a tests ── */
static int test_hash_fnv1a(void) {
    /* Known FNV-1a test vector: empty string */
    uint64_t h = hash_fnv1a((const uint8_t *)"", 0);
    /* FNV-1a 32-bit offset basis = 2166136261, 64-bit = 14695981039346656037 */
    if (h != 2166136261ULL && h != 14695981039346656037ULL) {
        printf("FAIL: test_hash_fnv1a (empty string hash = %llu)\n", (unsigned long long)h);
        return 1;
    }
    /* Non-empty: "a" */
    h = hash_fnv1a((const uint8_t *)"a", 1);
    if (h == 0) {
        printf("FAIL: test_hash_fnv1a (hash of 'a' should not be 0)\n");
        return 1;
    }
    printf("PASS: test_hash_fnv1a\n");
    return 0;
}

/* ── Bounds-checked reader tests ── */
static int test_bounds_readers(void) {
    uint8_t buf[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};

    /* Normal reads — signature is (data, size, offset) */
    uint16_t v16le = read_u16_le(buf, sizeof(buf), 0);
    if (v16le != 0x0201) {
        printf("FAIL: test_bounds_readers (u16_le got 0x%04x, expected 0x0201)\n", v16le);
        return 1;
    }
    uint16_t v16be = read_u16_be(buf, sizeof(buf), 0);
    if (v16be != 0x0102) {
        printf("FAIL: test_bounds_readers (u16_be got 0x%04x, expected 0x0102)\n", v16be);
        return 1;
    }

    /* OOB reads should return 0 */
    uint32_t oob = read_u32_le(buf, sizeof(buf), 7);
    if (oob != 0) {
        printf("FAIL: test_bounds_readers (OOB read should return 0)\n");
        return 1;
    }

    printf("PASS: test_bounds_readers\n");
    return 0;
}

/* ── SHA-256 test ── */
static int test_sha256(void) {
    /* SHA-256 of empty string: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 */
    uint8_t hash[32];
    sha256_hash((const uint8_t *)"", 0, hash);
    if (hash[0] != 0xe3 || hash[1] != 0xb0 || hash[2] != 0xc4) {
        printf("FAIL: test_sha256 (empty string hash mismatch)\n");
        return 1;
    }
    printf("PASS: test_sha256\n");
    return 0;
}

/* ── SBOM scan test ── */
static int test_sbom_scan(void) {
    uint8_t buf[128] = {0};
    const char *text = "Some prefix data BusyBox v1.30.1 multi-call binary";
    memcpy(buf, text, strlen(text));

    component_t components[16];
    size_t count = 0;
    int rc = sbom_scan(buf, strlen(text), components, 16, &count);
    if (rc != 0 || count == 0) {
        printf("FAIL: test_sbom_scan (rc=%d, count=%zu)\n", rc, count);
        return 1;
    }

    int found_busybox = 0;
    for (size_t i = 0; i < count; i++) {
        if (strcasecmp(components[i].name, "busybox") == 0 &&
            strcmp(components[i].version, "1.30.1") == 0 &&
            strcmp(components[i].ecosystem, "unknown") == 0) {
            found_busybox = 1;
            break;
        }
    }

    if (!found_busybox) {
        printf("FAIL: test_sbom_scan (busybox v1.30.1 not found among %zu components)\n", count);
        for (size_t i = 0; i < count; i++) {
            printf("  [%zu] %s %s\n", i, components[i].name, components[i].version);
        }
        return 1;
    }

    printf("PASS: test_sbom_scan\n");
    return 0;
}

/* ── Extracted-tree scanning tests ── */
static int rm_cb(const char *p, const struct stat *sb, int flag, struct FTW *ftw) {
    (void)sb; (void)flag; (void)ftw;
    return remove(p);
}
static void rm_rf(const char *dir) { nftw(dir, rm_cb, 16, FTW_DEPTH | FTW_PHYS); }

static void put_file(const char *dir, const char *rel, const void *data, size_t len) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, rel);
    char parent[512];
    snprintf(parent, sizeof(parent), "%s", path);
    char *slash = strrchr(parent, '/');
    if (slash) { *slash = '\0'; mkdirp(parent); }
    FILE *f = fopen(path, "wb");
    if (f) { fwrite(data, 1, len, f); fclose(f); }
}

static size_t make_gzip(const char *msg, uint8_t *out, size_t cap) {
    z_stream z;
    memset(&z, 0, sizeof(z));
    if (deflateInit2(&z, 9, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) return 0;
    z.next_in = (Bytef *)msg;
    z.avail_in = (uInt)strlen(msg);
    z.next_out = out;
    z.avail_out = (uInt)cap;
    deflate(&z, Z_FINISH);
    size_t n = cap - z.avail_out;
    deflateEnd(&z);
    return n;
}

static int test_tree_scan(void) {
    char root[] = "/tmp/automata_tree_XXXXXX";
    if (mkdtemp(root) == NULL) { printf("FAIL: test_tree_scan (mkdtemp)\n"); return 1; }

    const char *pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n-----END RSA PRIVATE KEY-----\n";
    put_file(root, "etc/key.pem", pem, strlen(pem));
    const char *bb = "xx BusyBox v1.30.1 multi-call binary";
    put_file(root, "bin/busybox", bb, strlen(bb));
    uint8_t elf[128];
    memset(elf, 0, sizeof(elf));
    make_elf_header(elf);
    put_file(root, "bin/app", elf, sizeof(elf));
    uint8_t gz[512];
    size_t gzlen = make_gzip("junk BusyBox v1.29.0 multi-call binary junk", gz, sizeof(gz));
    put_file(root, "data/blob.gz", gz, gzlen);
    /* A symlink to a host file must never be read */
    char link[512];
    snprintf(link, sizeof(link), "%s/etc/hostpasswd", root);
    if (symlink("/etc/passwd", link) != 0) { /* ignore: test still checks counts */ }

    elf_info_t elfs[16];
    secret_finding_t secrets[16];
    component_t comps[16];
    int rc = 1;

    /* 1. non-recursive */
    tree_limits_t lim;
    tree_limits_default(&lim);
    tree_results_t tr;
    memset(&tr, 0, sizeof(tr));
    tr.elfs = elfs; tr.max_elfs = 16;
    tr.secrets = secrets; tr.max_secrets = 16;
    tr.components = comps; tr.max_components = 16;
    tree_scan(root, root, &lim, &tr);

    if (tr.files_scanned != 4) {
        printf("FAIL: test_tree_scan (scanned %zu files, expected 4: symlink must be skipped)\n", tr.files_scanned);
        goto done;
    }
    if (tr.num_elfs != 1 || strcmp(elfs[0].path, "bin/app") != 0 || strcmp(elf_arch_string(elfs[0].e_machine), "ARM") != 0) {
        printf("FAIL: test_tree_scan (ELF: n=%zu path='%s')\n", tr.num_elfs, tr.num_elfs ? elfs[0].path : "");
        goto done;
    }
    int key_ok = 0;
    for (size_t i = 0; i < tr.num_secrets; i++)
        if (secrets[i].type == PRIVATE_KEY && strcmp(secrets[i].source, "etc/key.pem") == 0) key_ok = 1;
    if (!key_ok) { printf("FAIL: test_tree_scan (private key not attributed to etc/key.pem)\n"); goto done; }
    if (tr.num_components != 1 || strcasecmp(comps[0].name, "busybox") != 0 ||
        strcmp(comps[0].version, "1.30.1") != 0 || strcmp(comps[0].location, "bin/busybox") != 0) {
        printf("FAIL: test_tree_scan (non-recursive components: n=%zu)\n", tr.num_components);
        goto done;
    }

    /* 2. recursive: the gzip's contents (BusyBox 1.29.0) become visible */
    lim.recursive = 1;
    memset(&tr, 0, sizeof(tr));
    tr.elfs = elfs; tr.max_elfs = 16;
    tr.secrets = secrets; tr.max_secrets = 16;
    tr.components = comps; tr.max_components = 16;
    tree_scan(root, root, &lim, &tr);

    int nested_ok = 0;
    for (size_t i = 0; i < tr.num_components; i++)
        if (strcmp(comps[i].version, "1.29.0") == 0 && strstr(comps[i].location, ".nested") != NULL) nested_ok = 1;
    if (!nested_ok || tr.nested_extractions < 1) {
        printf("FAIL: test_tree_scan (recursive: nested component missing, components=%zu nested=%zu)\n",
               tr.num_components, tr.nested_extractions);
        goto done;
    }
    printf("PASS: test_tree_scan\n");
    rc = 0;
done:
    rm_rf(root);
    return rc;
}

/* Paths come from firmware and are attacker-controlled: terminal and JSON output must be safe. */
static int test_report_escaping(void) {
    char *buf = NULL;
    size_t blen = 0;
    FILE *f = open_memstream(&buf, &blen);
    if (!f) { printf("FAIL: test_report_escaping (open_memstream)\n"); return 1; }
    report_json_string(f, "a\"b\\c\n\x1b[31m");
    report_json_string(f, "bad\xfftext");
    report_print_safe(f, "x\x1b[2Jy");
    fclose(f);
    int ok = buf && strstr(buf, "\\\"") && strstr(buf, "\\n") && strstr(buf, "\\u001b") &&
             strstr(buf, "\\ufffd") && !strchr(buf, '\x1b') && strstr(buf, "x?[2Jy");
    free(buf);
    if (!ok) { printf("FAIL: test_report_escaping\n"); return 1; }
    printf("PASS: test_report_escaping\n");
    return 0;
}

/* ── Secrets: false-positive regressions from the IoTGoat scan ── */
static int count_secrets(const char *text, unsigned flags, secret_type_t type) {
    secret_finding_t f[16];
    size_t n = 0;
    secrets_scan_ex((const uint8_t *)text, strlen(text), f, 16, &n, flags);
    int c = 0;
    for (size_t i = 0; i < n; i++) if (f[i].type == type) c++;
    return c;
}

static int test_secrets_false_positives(void) {
    /* a PEM header with nothing after it is a parser constant (mbedTLS), not a key */
    if (count_secrets("-----BEGIN RSA PRIVATE KEY-----", 0, PRIVATE_KEY) != 0 ||
        count_secrets("-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----\n", 0, PRIVATE_KEY) != 0 ||
        count_secrets("-----BEGIN CERTIFICATE-----", 0, CERTIFICATE) != 0) {
        printf("FAIL: test_secrets_false_positives (header-only PEM accepted)\n");
        return 1;
    }
    /* variable references and format strings are not hard-coded passwords */
    if (count_secrets("password=$PASSWORD\n", 0, PASSWORD) != 0 ||
        count_secrets("password=%s&user=x", 0, PASSWORD) != 0 ||
        count_secrets("password=\n", 0, PASSWORD) != 0) {
        printf("FAIL: test_secrets_false_positives (password reference accepted)\n");
        return 1;
    }
    /* keyword patterns do not apply to compiled binaries */
    if (count_secrets("password=hunter2hunter2", SECRETS_F_BINARY, PASSWORD) != 0) {
        printf("FAIL: test_secrets_false_positives (keyword matched inside a binary)\n");
        return 1;
    }
    /* true positives still found */
    if (count_secrets("wifi password=hunter2hunter2\n", 0, PASSWORD) != 1 ||
        count_secrets("root:$1$xyz$abcdefghijklmnopqrstuv:0:0:root:/root:/bin/ash\n", 0, PASSWORD_HASH) != 1 ||
        count_secrets("-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123\n\nMHcCAQEEIIrYSSNQFaA2Hwf1duRSxKtLUvVthYWkMSz6/Q9HEAXToAoGCCqGSM49AwEHoUQDQgAE\n-----END EC PRIVATE KEY-----\n", 0, PRIVATE_KEY) != 1) {
        printf("FAIL: test_secrets_false_positives (real secret missed)\n");
        return 1;
    }
    printf("PASS: test_secrets_false_positives\n");
    return 0;
}

/* ── ELF kinds: kernel modules and libraries must not get meaningless NX/PIE verdicts ── */
static void make_elf_ph(uint8_t *p, uint16_t e_type, uint32_t ph_type, uint32_t ph_flags) {
    memset(p, 0, 128);
    make_elf_header(p);
    p[16] = (uint8_t)e_type;
    p[28] = 52;                 /* e_phoff */
    p[44] = 1;                  /* e_phnum */
    p[42] = 32;                 /* e_phentsize */
    for (int k = 0; k < 4; k++) p[52 + k] = (uint8_t)(ph_type >> (8 * k));
    p[52 + 24] = (uint8_t)ph_flags;
}

static int test_elf_kinds(void) {
    uint8_t b[128];
    elf_info_t e;

    memset(b, 0, sizeof(b));
    make_elf_header(b);
    b[16] = 1;                                           /* ET_REL, e.g. a kernel module */
    if (elf_parse_buf(b, sizeof(b), &e) != 0 || e.kind != ELF_KIND_RELOCATABLE ||
        strcmp(elf_nx_string(&e), "n/a") != 0 || strcmp(elf_pie_string(&e), "n/a") != 0 ||
        strcmp(elf_relro_string(&e), "n/a") != 0) {
        printf("FAIL: test_elf_kinds (relocatable object gets NX/PIE/RELRO verdicts)\n");
        return 1;
    }

    make_elf_ph(b, 3, 6 /* PT_PHDR: no GNU_STACK, no INTERP */, 0);
    if (elf_parse_buf(b, sizeof(b), &e) != 0 || e.kind != ELF_KIND_SHARED || e.is_pie ||
        strcmp(elf_pie_string(&e), "n/a") != 0 || strcmp(elf_nx_string(&e), "unknown") != 0) {
        printf("FAIL: test_elf_kinds (shared object misreported: kind=%d)\n", e.kind);
        return 1;
    }

    make_elf_ph(b, 3, 3 /* PT_INTERP */, 0);
    if (elf_parse_buf(b, sizeof(b), &e) != 0 || e.kind != ELF_KIND_PIE || !e.is_pie) {
        printf("FAIL: test_elf_kinds (PIE executable not recognised)\n");
        return 1;
    }

    make_elf_ph(b, 2, 0x6474e551 /* PT_GNU_STACK */, 7 /* RWE */);
    if (elf_parse_buf(b, sizeof(b), &e) != 0 || e.kind != ELF_KIND_EXEC || !e.has_gnu_stack || e.has_nx ||
        strcmp(elf_nx_string(&e), "no") != 0 || strcmp(elf_pie_string(&e), "no") != 0) {
        printf("FAIL: test_elf_kinds (RWE stack not reported as NX off)\n");
        return 1;
    }

    make_elf_ph(b, 2, 0x6474e551, 6 /* RW */);
    if (elf_parse_buf(b, sizeof(b), &e) != 0 || !e.has_nx || strcmp(elf_nx_string(&e), "yes") != 0) {
        printf("FAIL: test_elf_kinds (RW stack not reported as NX on)\n");
        return 1;
    }
    printf("PASS: test_elf_kinds\n");
    return 0;
}

/* ── SBOM: OpenWrt opkg package database ── */
static int test_sbom_opkg(void) {
    const char *status =
        "Package: miniupnpd\nVersion: 2.1-1\nDepends: libc, iptables\nStatus: install user installed\n\n"
        "Package: kernel\nVersion: 4.9.152-1-1fd2f1d8d1e1ff0e0b1e5d5c1d1c6a5a\nStatus: install user installed\n\n"
        "Package: libopenssl\nVersion: 1.0.2q-1\nStatus: install user installed\n\n"
        "Package: base-files\nVersion: 194-r7676-cddd7b4c77\nStatus: install user installed\n\n"
        "Package: not-installed\nVersion: 99.0\nStatus: deinstall ok not-installed\n\n"
        "Package: missing-status\nVersion: 88.0\n";
    component_t c[16];
    size_t n = 0;
    if (sbom_parse_opkg_status((const uint8_t *)status, strlen(status), c, 16, &n) != 0 || n != 4) {
        printf("FAIL: test_sbom_opkg (parsed %zu packages)\n", n);
        return 1;
    }
    int mini = 0, kern = 0, ssl = 0;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(c[i].name, "miniupnpd") == 0 && strcmp(c[i].version, "2.1-1") == 0 && strcmp(c[i].ecosystem, "OpenWrt") == 0) mini = 1;
        if (strcmp(c[i].name, "linux-kernel") == 0 && strcmp(c[i].version, "4.9.152-1-1fd2f1d8d1e1ff0e0b1e5d5c1d1c6a5a") == 0) kern = 1;
        if (strcmp(c[i].name, "openssl") == 0 && strcmp(c[i].version, "1.0.2q-1") == 0) ssl = 1;
    }
    if (!mini || !kern || !ssl) {
        printf("FAIL: test_sbom_opkg (miniupnpd=%d kernel=%d openssl=%d)\n", mini, kern, ssl);
        return 1;
    }

    /* and through the tree scanner: usr/lib/opkg/status inside an extracted rootfs */
    char root[] = "/tmp/automata_opkg_XXXXXX";
    if (mkdtemp(root) == NULL) { printf("FAIL: test_sbom_opkg (mkdtemp)\n"); return 1; }
    put_file(root, "usr/lib/opkg/status", status, strlen(status));
    component_t comps[16];
    tree_results_t tr;
    memset(&tr, 0, sizeof(tr));
    tr.components = comps; tr.max_components = 16;
    tree_scan(root, root, NULL, &tr);
    int ok = 0;
    for (size_t i = 0; i < tr.num_components; i++)
        if (strcmp(comps[i].name, "miniupnpd") == 0 && strcmp(comps[i].source, "opkg") == 0 &&
            strstr(comps[i].location, "opkg/status") != NULL) ok = 1;
    rm_rf(root);
    if (!ok || tr.num_components != 4) {
        printf("FAIL: test_sbom_opkg (tree scan produced %zu components)\n", tr.num_components);
        return 1;
    }
    char root2[] = "/tmp/automata_opkg_identity_XXXXXX";
    if (mkdtemp(root2) == NULL) return 1;
    const char *banner = "OpenSSL 1.0.2q\n";
    const char *one_pkg = "Package: libopenssl\nVersion: 1.0.2q\nStatus: install user installed\n";
    put_file(root2, "etc/banner", banner, strlen(banner));
    put_file(root2, "usr/lib/opkg/status", one_pkg, strlen(one_pkg));
    component_t identity[8]; tree_results_t idtr; memset(&idtr, 0, sizeof(idtr));
    idtr.components = identity; idtr.max_components = 8;
    tree_scan(root2, root2, NULL, &idtr);
    int saw_string = 0, saw_opkg = 0;
    for (size_t i = 0; i < idtr.num_components; ++i) {
        if (!strcmp(identity[i].name, "openssl") && !strcmp(identity[i].version, "1.0.2q")) {
            if (!strcmp(identity[i].ecosystem, "unknown")) saw_string = 1;
            if (!strcmp(identity[i].ecosystem, "OpenWrt")) saw_opkg = 1;
        }
    }
    rm_rf(root2);
    if (!saw_string || !saw_opkg || idtr.num_components != 2) {
        printf("FAIL: test_sbom_opkg (evidence provenance collapsed: count=%zu string=%d opkg=%d)\n", idtr.num_components, saw_string, saw_opkg);
        return 1;
    }
    printf("PASS: test_sbom_opkg\n");
    return 0;
}

/* ── CVE ranges validated against NVD/OSV/JFrog data for the IoTGoat image ── */

/* ── CVE mirror regression test: synthetic fixture, never production vulnerability data ── */
static int test_cve_database(void) {
    char path[] = "/tmp/automata_cve_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) return 1;
    close(fd);
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) { unlink(path); return 1; }
    const char *schema =
        "CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);"
        "CREATE TABLE advisories(id TEXT PRIMARY KEY,summary TEXT,severity TEXT,source TEXT,source_url TEXT,cvss_vector TEXT);"
        "CREATE TABLE affected(advisory_id TEXT,ecosystem TEXT,package_name TEXT,range_type TEXT,introduced TEXT,fixed TEXT,last_affected TEXT,exact_version TEXT);"
        "CREATE TABLE cpe_mappings(package_name TEXT,ecosystem TEXT,part TEXT,vendor TEXT,product TEXT,cpe23_uri TEXT,mapping_source TEXT,evidence_url TEXT);"
        "CREATE TABLE nvd_advisories(id TEXT PRIMARY KEY,description TEXT,severity TEXT,cvss_vector TEXT,source_url TEXT,published TEXT,modified TEXT);"
        "CREATE TABLE nvd_cpe_matches(id INTEGER PRIMARY KEY,cve_id TEXT,config_index INTEGER,criteria TEXT,part TEXT,vendor TEXT,product TEXT,criteria_version TEXT,vulnerable INTEGER,version_start_including TEXT,version_start_excluding TEXT,version_end_including TEXT,version_end_excluding TEXT,simple_applicability INTEGER,match_criteria_id TEXT);"
        "INSERT INTO metadata VALUES('dataset_version','test-fixture-v1');"
        "INSERT INTO metadata VALUES('nvd_synced_at','2025-01-01T00:00:00Z');"
        "INSERT INTO advisories VALUES('CVE-2020-0001','Fixture semver advisory','UNKNOWN','OSV','https://example.invalid/advisory','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');"
        "INSERT INTO affected VALUES('CVE-2020-0001','Go','openssl','SEMVER','1.0.0','2.0.0','','');"
        "INSERT INTO advisories VALUES('CVE-2020-0002','Fixture exact advisory','UNKNOWN','OSV','','');"
        "INSERT INTO affected VALUES('CVE-2020-0002','Debian','busybox','EXACT','','','','1.2.3-r1');"
        "INSERT INTO advisories VALUES('CVE-2020-0003','Unsupported ecosystem range','UNKNOWN','OSV','','');"
        "INSERT INTO affected VALUES('CVE-2020-0003','Debian','dnsmasq','ECOSYSTEM','1.0','2.0','','');"
        "INSERT INTO advisories VALUES('CVE-2020-0006','OpenWrt package revision range','HIGH','OSV','','');"
        "INSERT INTO affected VALUES('CVE-2020-0006','OpenWrt','busybox','ECOSYSTEM','1.28.4-1','1.28.4-3','','');"
        "INSERT INTO cpe_mappings VALUES('linux','OpenWrt','o','linux','linux_kernel','cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*','test','https://example.invalid/cpe-map');"
        "INSERT INTO cpe_mappings VALUES('linux','unknown','o','linux','linux_kernel','cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*','test','https://example.invalid/cpe-map');"
        "INSERT INTO cpe_mappings VALUES('openssl','unknown','a','openssl','openssl','cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*','test','https://example.invalid/cpe-map');"
        "INSERT INTO cpe_mappings VALUES('curl','unknown','a','haxx','curl','cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*','test','https://nvd.nist.gov/vuln/detail/CVE-2016-8616');"
        "INSERT INTO cpe_mappings VALUES('dnsmasq','unknown','a','thekelleys','dnsmasq','cpe:2.3:a:thekelleys:dnsmasq:*:*:*:*:*:*:*:*','test','https://nvd.nist.gov/vuln/detail/CVE-2023-28450');"
        "INSERT INTO nvd_advisories VALUES('CVE-2020-0004','NVD fixture advisory','HIGH','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','https://nvd.nist.gov/vuln/detail/CVE-2020-0004','','');"
        "INSERT INTO nvd_cpe_matches VALUES(1,'CVE-2020-0004',0,'cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*','o','linux','linux_kernel','*',1,'1.0.0','','','2.0.0',1,'fixture-match-id');"
        "INSERT INTO nvd_advisories VALUES('CVE-2020-0005','NVD exact opaque version','UNKNOWN','','https://nvd.nist.gov/vuln/detail/CVE-2020-0005','','');"
        "INSERT INTO nvd_cpe_matches VALUES(2,'CVE-2020-0005',0,'cpe:2.3:o:linux:linux_kernel:1.2.3h:*:*:*:*:*:*:*','o','linux','linux_kernel','1.2.3h',1,'','','','',1,'fixture-exact-id');"
        "INSERT INTO nvd_advisories VALUES('CVE-2020-0007','OpenSSL alpha-suffix range','HIGH','','https://nvd.nist.gov/vuln/detail/CVE-2020-0007','','');"
        "INSERT INTO nvd_cpe_matches VALUES(3,'CVE-2020-0007',0,'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*','a','openssl','openssl','*',1,'1.0.2','','','1.0.2u',1,'fixture-openssl-id');"
        "INSERT INTO nvd_advisories VALUES('CVE-2016-8616','curl range regression','MEDIUM','','https://nvd.nist.gov/vuln/detail/CVE-2016-8616','','');"
        "INSERT INTO nvd_cpe_matches VALUES(4,'CVE-2016-8616',0,'cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*','a','haxx','curl','*',1,'','','','7.51.0',1,'fixture-curl-id');"
        "INSERT INTO nvd_advisories VALUES('CVE-2023-28450','dnsmasq range regression','HIGH','','https://nvd.nist.gov/vuln/detail/CVE-2023-28450','','');"
        "INSERT INTO nvd_cpe_matches VALUES(5,'CVE-2023-28450',0,'cpe:2.3:a:thekelleys:dnsmasq:*:*:*:*:*:*:*:*','a','thekelleys','dnsmasq','*',1,'','','','2.90',1,'fixture-dnsmasq-id');";
    char *err = NULL;
    int ok = sqlite3_exec(db, schema, NULL, NULL, &err) == SQLITE_OK;
    if (err) sqlite3_free(err);
    sqlite3_close(db);
    if (!ok || cve_set_database_path(path) != 0) { unlink(path); return 1; }

    component_t comps[3]; memset(comps, 0, sizeof(comps));
    strcpy(comps[0].name, "openssl"); strcpy(comps[0].version, "1.5.0"); strcpy(comps[0].source, "test"); strcpy(comps[0].ecosystem, "Go");
    strcpy(comps[1].name, "busybox"); strcpy(comps[1].version, "1.2.3-r1"); strcpy(comps[1].source, "test"); strcpy(comps[1].ecosystem, "Debian");
    strcpy(comps[2].name, "dnsmasq"); strcpy(comps[2].version, "1.5"); strcpy(comps[2].source, "test"); strcpy(comps[2].ecosystem, "Debian");
    cve_entry_t out[8]; size_t n = 0;
    int rc = cve_check(comps, 3, out, 8, &n);
    int semver = 0, exact = 0, unsupported = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!strcmp(out[i].cve_id, "CVE-2020-0001") && !strcmp(out[i].match, "VERSION_RANGE_MATCH") &&
            !strcmp(out[i].source, "OSV") && !strcmp(out[i].matched_version, "1.5.0")) semver = 1;
        if (!strcmp(out[i].cve_id, "CVE-2020-0002")) exact = 1;
        if (!strcmp(out[i].cve_id, "CVE-2020-0003")) unsupported = 1;
    }
    component_t prefixed = comps[0];
    strcpy(prefixed.version, "v1.5.0");
    size_t prefixed_n = 0;
    cve_check(&prefixed, 1, out, 8, &prefixed_n);
    int prefixed_ok = prefixed_n == 1 && !strcmp(out[0].cve_id, "CVE-2020-0001");
    component_t stripped_release = comps[1];
    strcpy(stripped_release.version, "1.2.3");
    size_t stripped_n = 99;
    cve_check(&stripped_release, 1, out, 8, &stripped_n);
    int release_preserved = stripped_n == 0;
    int metadata = strstr(cve_dataset_version(), "OSV:test-fixture-v1|NVD:2025-01-01") != NULL && cve_dataset_size() == 9;
    component_t nvd_component; memset(&nvd_component, 0, sizeof(nvd_component));
    strcpy(nvd_component.name, "linux"); strcpy(nvd_component.version, "1.5.0");
    strcpy(nvd_component.ecosystem, "OpenWrt"); strcpy(nvd_component.source, "opkg");
    cve_entry_t nvd_out[4]; size_t nvd_count = 0;
    cve_check(&nvd_component, 1, nvd_out, 4, &nvd_count);
    int nvd_match = nvd_count == 1 && !strcmp(nvd_out[0].cve_id, "CVE-2020-0004") &&
                    !strcmp(nvd_out[0].source, "NVD") &&
                    !strcmp(nvd_out[0].match, "NVD_CPE_RANGE_MATCH") &&
                    !strcmp(nvd_out[0].range_start, "1.0.0") &&
                    !strcmp(nvd_out[0].range_end, "2.0.0") &&
                    nvd_out[0].range_start_inclusive && !nvd_out[0].range_end_inclusive;
    strcpy(nvd_component.version, "2.0.0");
    size_t nvd_boundary_count = 99;
    cve_check(&nvd_component, 1, nvd_out, 4, &nvd_boundary_count);
    int nvd_boundary = nvd_boundary_count == 0;
    strcpy(nvd_component.version, "1.2.3h");
    size_t nvd_exact_count = 0;
    cve_check(&nvd_component, 1, nvd_out, 4, &nvd_exact_count);
    int nvd_exact = 0;
    for (size_t i = 0; i < nvd_exact_count; ++i)
        if (!strcmp(nvd_out[i].cve_id, "CVE-2020-0005") &&
            !strcmp(nvd_out[i].match, "NVD_CPE_EXACT_MATCH") &&
            !strcmp(nvd_out[i].range_start, "1.2.3h") && nvd_out[i].range_start_inclusive)
            nvd_exact = 1;
    component_t opkg_revision; memset(&opkg_revision, 0, sizeof(opkg_revision));
    strcpy(opkg_revision.name, "busybox"); strcpy(opkg_revision.version, "1.28.4-2");
    strcpy(opkg_revision.ecosystem, "OpenWrt"); strcpy(opkg_revision.source, "opkg");
    size_t opkg_range_count = 0;
    cve_check(&opkg_revision, 1, nvd_out, 4, &opkg_range_count);
    int opkg_range = opkg_range_count == 1 && !strcmp(nvd_out[0].cve_id, "CVE-2020-0006");
    component_t string_openssl; memset(&string_openssl, 0, sizeof(string_openssl));
    strcpy(string_openssl.name, "openssl"); strcpy(string_openssl.version, "1.0.2h");
    strcpy(string_openssl.ecosystem, "unknown"); strcpy(string_openssl.source, "string");
    size_t string_cpe_count = 0;
    cve_check(&string_openssl, 1, nvd_out, 4, &string_cpe_count);
    int string_cpe = string_cpe_count == 1 && !strcmp(nvd_out[0].cve_id, "CVE-2020-0007");
    component_t string_curl; memset(&string_curl, 0, sizeof(string_curl));
    strcpy(string_curl.name, "curl"); strcpy(string_curl.version, "7.36.0");
    strcpy(string_curl.ecosystem, "unknown"); strcpy(string_curl.source, "string");
    size_t curl_count = 0;
    cve_check(&string_curl, 1, nvd_out, 4, &curl_count);
    int curl_old_version = curl_count == 1 && !strcmp(nvd_out[0].cve_id, "CVE-2016-8616");
    component_t string_dnsmasq; memset(&string_dnsmasq, 0, sizeof(string_dnsmasq));
    strcpy(string_dnsmasq.name, "dnsmasq"); strcpy(string_dnsmasq.version, "2.78");
    strcpy(string_dnsmasq.ecosystem, "unknown"); strcpy(string_dnsmasq.source, "string");
    size_t dnsmasq_count = 0;
    cve_check(&string_dnsmasq, 1, nvd_out, 4, &dnsmasq_count);
    int dnsmasq_old_version = dnsmasq_count == 1 && !strcmp(nvd_out[0].cve_id, "CVE-2023-28450");
    size_t empty_count = 99;
    cve_check(NULL, 0, out, 8, &empty_count);
    int empty_metadata = empty_count == 0 && strstr(cve_dataset_version(), "OSV:test-fixture-v1|NVD:2025-01-01") != NULL && cve_dataset_size() == 9;
    char report_path[1024];
    const char *report_override = getenv("AUTOMATA_CVE_TEST_REPORT_OUT");
    int keep_report = report_override && *report_override && strlen(report_override) < sizeof(report_path);
    int report_fd = -1;
    if (keep_report) {
        snprintf(report_path, sizeof(report_path), "%s", report_override);
        report_fd = 0; /* report_json() creates/truncates this path */
    } else {
        snprintf(report_path, sizeof(report_path), "/tmp/automata_cve_report_XXXXXX");
        report_fd = mkstemp(report_path);
    }
    int report_ok = 0;
    if (report_fd >= 0) {
        if (!keep_report) close(report_fd);
        analysis_result_t report;
        memset(&report, 0, sizeof(report));
        snprintf(report.filename, sizeof(report.filename), "fixture.bin");
        report.engine_version = AUTOMATA_VERSION;
        report.dataset_version = cve_dataset_version();
        report.dataset_records = cve_dataset_size();
        report.components = comps; report.num_components = 3;
        report.cves = out; report.num_cves = n;
        report_json(&report, report_path);
        char json[16384];
        FILE *rf = fopen(report_path, "rb");
        size_t json_len = rf ? fread(json, 1, sizeof(json) - 1, rf) : 0;
        if (rf) fclose(rf);
        json[json_len] = '\0';
        report_ok = strstr(json, "\"schema_version\": \"1.2\"") != NULL &&
                    strstr(json, "\"match\": \"VERSION_RANGE_MATCH\"") != NULL &&
                    strstr(json, "\"source_url\": \"https://example.invalid/advisory\"") != NULL &&
                    strstr(json, "\"ecosystem\": \"Go\"") != NULL &&
                    strstr(json, "\"range_type\": \"SEMVER\"") != NULL &&
                    strstr(json, "\"cvss_vector\": \"CVSS:3.1/") != NULL &&
                    strstr(json, "\"matched_candidates\": 2") != NULL &&
                    strstr(json, "\"severity\": \"info\"") != NULL;
        if (!keep_report) unlink(report_path);
    }
    strcpy(comps[0].version, "2.0.0");
    size_t boundary_n = 0;
    cve_check(&comps[0], 1, out, 8, &boundary_n);
    int boundary = boundary_n == 0;
    component_t unknown = comps[0];
    strcpy(unknown.version, "1.5.0"); strcpy(unknown.ecosystem, "unknown");
    size_t unknown_n = 99;
    cve_check(&unknown, 1, out, 8, &unknown_n);
    int unknown_safe = unknown_n == 0;
    strcpy(unknown.ecosystem, "Debian");
    size_t wrong_ecosystem_n = 99;
    cve_check(&unknown, 1, out, 8, &wrong_ecosystem_n);
    int ecosystem_safe = wrong_ecosystem_n == 0;
    component_t prerelease = comps[0];
    strcpy(prerelease.version, "1.5.0-rc.1");
    size_t prerelease_n = 99;
    cve_check(&prerelease, 1, out, 8, &prerelease_n);
    int prerelease_match = prerelease_n == 1 &&
                           !strcmp(out[0].cve_id, "CVE-2020-0001");
    strcpy(prerelease.version, "01.5.0");
    size_t leading_zero_n = 99;
    cve_check(&prerelease, 1, out, 8, &leading_zero_n);
    int leading_zero_safe = leading_zero_n == 0;
    strcpy(prerelease.version, "1.5.0.4");
    size_t four_part_n = 99;
    cve_check(&prerelease, 1, out, 8, &four_part_n);
    int four_part_safe = four_part_n == 0;
    unlink(path);
    cve_set_database_path("/nonexistent/automata-no-db.sqlite");
    size_t missing_n = 99;
    cve_check(&comps[0], 1, out, 8, &missing_n);
    int missing_safe = missing_n == 0 && !strcmp(cve_dataset_version(), "unavailable");
    char invalid_path[] = "/tmp/automata_cve_invalid_XXXXXX";
    int invalid_fd = mkstemp(invalid_path);
    int invalid_safe = 0;
    if (invalid_fd >= 0) {
        close(invalid_fd);
        sqlite3 *bad_db = NULL;
        if (sqlite3_open(invalid_path, &bad_db) == SQLITE_OK) {
            sqlite3_exec(bad_db, "CREATE TABLE not_the_mirror(value TEXT)", NULL, NULL, NULL);
            sqlite3_close(bad_db);
            cve_set_database_path(invalid_path);
            size_t invalid_n = 99;
            cve_check(&comps[0], 1, out, 8, &invalid_n);
            invalid_safe = invalid_n == 0 && !strcmp(cve_dataset_version(), "unavailable");
        }
        unlink(invalid_path);
    }
    cve_set_database_path(NULL);
    if (rc || !semver || !exact || unsupported || !prefixed_ok || !release_preserved || !metadata || !empty_metadata || !boundary || !unknown_safe || !ecosystem_safe || !prerelease_match || !leading_zero_safe || !four_part_safe || !report_ok || !nvd_match || !nvd_boundary || !nvd_exact || !opkg_range || !string_cpe || !curl_old_version || !dnsmasq_old_version || !missing_safe || !invalid_safe) {
        printf("FAIL: test_cve_database (rc=%d semver=%d exact=%d unsupported=%d prefixed=%d release=%d metadata=%d empty_metadata=%d boundary=%d unknown=%d ecosystem=%d prerelease_match=%d leading_zero=%d four_part=%d report=%d nvd=%d nvd_boundary=%d nvd_exact=%d opkg_range=%d string_cpe=%d curl=%d dnsmasq=%d missing=%d invalid=%d)\n",
               rc, semver, exact, unsupported, prefixed_ok, release_preserved, metadata, empty_metadata, boundary, unknown_safe, ecosystem_safe, prerelease_match, leading_zero_safe, four_part_safe, report_ok, nvd_match, nvd_boundary, nvd_exact, opkg_range, string_cpe, curl_old_version, dnsmasq_old_version, missing_safe, invalid_safe);
        return 1;
    }
    printf("PASS: test_cve_database\n");
    return 0;
}

/* The caller indexes its arrays with the reported count: it must never exceed what fits. */
static int test_counts_are_clamped(void) {
    char text[2048];
    text[0] = '\0';
    for (int i = 0; i < 30; i++) {
        char one[64];
        snprintf(one, sizeof(one), "BusyBox v1.%d.0 multi-call binary\n", i);
        strcat(text, one);
    }
    component_t c[4];
    size_t n = 0;
    sbom_scan((const uint8_t *)text, strlen(text), c, 4, &n);
    if (n > 4) { printf("FAIL: test_counts_are_clamped (sbom reported %zu for 4 slots)\n", n); return 1; }

    component_t many[40];
    memset(many, 0, sizeof(many));
    for (int i = 0; i < 40; i++) {
        strcpy(many[i].name, "busybox");
        snprintf(many[i].version, sizeof(many[i].version), "1.%d.0", i + 1);
    }
    cve_entry_t out[2];
    size_t cn = 0;
    cve_check(many, 40, out, 2, &cn);
    if (cn > 2) { printf("FAIL: test_counts_are_clamped (cve_check reported %zu for 2 slots)\n", cn); return 1; }
    printf("PASS: test_counts_are_clamped\n");
    return 0;
}

/* ── mkdirp: long paths and failures ── */
static int test_mkdirp(void) {
    char base[] = "/tmp/automata_mk_XXXXXX";
    if (mkdtemp(base) == NULL) { printf("FAIL: test_mkdirp (mkdtemp)\n"); return 1; }
    char deep[1024];
    snprintf(deep, sizeof(deep), "%s", base);
    for (int i = 0; i < 8; i++) strcat(deep, "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    int rc = mkdirp(deep);
    struct stat st;
    int created = (rc == 0 && stat(deep, &st) == 0 && S_ISDIR(st.st_mode));
    /* a regular file in the way must be an error, not silent success */
    char file[600];
    snprintf(file, sizeof(file), "%s/afile", base);
    put_file(base, "afile", "x", 1);
    char blocked[700];
    snprintf(blocked, sizeof(blocked), "%s/sub", file);
    int blocked_rc = mkdirp(blocked);
    rm_rf(base);
    if (strlen(deep) < 300 || !created) { printf("FAIL: test_mkdirp (long path not created, rc=%d)\n", rc); return 1; }
    if (blocked_rc == 0) { printf("FAIL: test_mkdirp (failure reported as success)\n"); return 1; }
    printf("PASS: test_mkdirp\n");
    return 0;
}

/* ── Report: fold container internals, group runs, keep untrusted strings safe ── */
static int test_report_findings_layout(void) {
    finding_t fs[32];
    size_t n = 0;
    memset(fs, 0, sizeof(fs));
    for (int i = 0; i < 6; i++) {                       /* 6 DTBs in a row */
        fs[n].offset = 0x1000 + (size_t)i * 0x800; fs[n].label = "Device Tree Blob"; fs[n].confidence = 1.0f; fs[n].type = SIG_DTB; n++;
    }
    fs[n].offset = 0x100000; fs[n].label = "SquashFS (LE)"; fs[n].confidence = 1.0f; fs[n].type = SIG_SQUASHFS_LE; fs[n].length = 0x50000; n++;
    for (int i = 0; i < 5; i++) {                       /* XZ blocks inside the SquashFS */
        fs[n].offset = 0x100100 + (size_t)i * 0x100; fs[n].label = "XZ Archive"; fs[n].confidence = 1.0f; fs[n].type = SIG_XZ; n++;
    }
    fs[n].offset = 0x200000; fs[n].label = "GZIP Archive"; fs[n].confidence = 0.9f; fs[n].type = SIG_GZIP; n++;
    fs[n].offset = 0x300000; fs[n].label = "SquashFS (LE)"; fs[n].confidence = 0.3f; fs[n].type = SIG_SQUASHFS_LE; n++;

    analysis_result_t res;
    memset(&res, 0, sizeof(res));
    snprintf(res.filename, sizeof(res.filename), "evil\x1b[2Jname.bin");
    res.findings = fs;
    res.num_findings = n;

    char path[] = "/tmp/automata_report_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) { printf("FAIL: test_report_findings_layout (mkstemp)\n"); return 1; }
    close(fd);
    report_human(&res, path);
    char buf[8192] = {0};
    FILE *f = fopen(path, "r");
    size_t got = f ? fread(buf, 1, sizeof(buf) - 1, f) : 0;
    if (f) fclose(f);
    unlink(path);
    buf[got] = '\0';

    int ok = strstr(buf, "x6") != NULL &&                         /* DTB run grouped */
             strstr(buf, "5 more findings inside this region hidden") != NULL &&
             strstr(buf, "XZ Archive") == NULL &&                 /* internals folded away */
             strstr(buf, "1 low-confidence findings hidden") != NULL &&
             strstr(buf, "GZIP Archive") != NULL;
    if (!ok) { printf("FAIL: test_report_findings_layout\n%s\n", buf); return 1; }

    res.show_all_findings = 1;
    f = fopen(path, "w"); if (f) fclose(f);
    report_human(&res, path);
    memset(buf, 0, sizeof(buf));
    f = fopen(path, "r");
    size_t got_verbose = f ? fread(buf, 1, sizeof(buf) - 1, f) : 0;
    if (f) fclose(f);
    buf[got_verbose] = '\0';
    unlink(path);
    if (strstr(buf, "XZ Archive") == NULL || strstr(buf, "conf: 0.30") == NULL) {
        printf("FAIL: test_report_findings_layout (-v must show everything)\n");
        return 1;
    }
    printf("PASS: test_report_findings_layout\n");
    return 0;
}

/* ── Image headers: Netgear CHK, Broadcom TRX, U-Boot uImage ── */
static int test_fwhdr_netgear_known_answer(void) {
    /* The 58-byte CHK header of Netgear R7000 V1.0.9.64_10.2.64 (header checksum 0x520a0ce8 over the header with that field zeroed) */
    static const uint8_t real[58] = {
        0x2a,0x23,0x24,0x5e,0x00,0x00,0x00,0x3a,0x01,0x01,0x00,0x09,0x40,0x0a,0x02,0x40,
        0x4d,0x68,0xfa,0xca,0x00,0x00,0x00,0x00,0x01,0xe3,0xc0,0x00,0x00,0x00,0x00,0x00,
        0x4d,0x68,0xfa,0xca,0x52,0x0a,0x0c,0xe8,0x55,0x31,0x32,0x48,0x32,0x37,0x30,0x54,
        0x30,0x30,0x5f,0x4e,0x45,0x54,0x47,0x45,0x41,0x52 };
    uint8_t h[58];
    memcpy(h, real, sizeof(h));
    memset(h + 0x24, 0, 4);
    uint32_t got = fwhdr_netgear_checksum(h, sizeof(h));
    if (got != 0x520a0ce8u) {
        printf("FAIL: test_fwhdr_netgear_known_answer (header checksum %08x, want 520a0ce8)\n", got);
        return 1;
    }
    /* the header alone is truncated (payload missing): reported as an integrity problem, not crashed on */
    fwhdr_t out[4];
    size_t n = 0;
    fwhdr_analyze(real, sizeof(real), out, 4, &n);
    if (n != 1 || strcmp(out[0].format, "NETGEAR CHK") != 0 || out[0].integrity != 0 ||
        strstr(out[0].summary, "U12H270T00_NETGEAR") == NULL || strstr(out[0].summary, "1.0.9.64_10.2.64") == NULL ||
        strstr(out[0].checks, "header checksum OK") == NULL) {
        printf("FAIL: test_fwhdr_netgear_known_answer (n=%zu, checks='%s')\n", n, n ? out[0].checks : "");
        return 1;
    }
    printf("PASS: test_fwhdr_netgear_known_answer\n");
    return 0;
}

static void put_le32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static void put_be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

static int test_fwhdr_chk_trx(void) {
    enum { KLEN = 400, RLEN = 600, TRX_LEN = 28 + KLEN + RLEN, CHK_LEN = 58 };
    static uint8_t img[CHK_LEN + TRX_LEN];
    memset(img, 0, sizeof(img));
    uint8_t *trx = img + CHK_LEN;
    memcpy(trx, "HDR0", 4);
    put_le32(trx + 4, TRX_LEN);
    trx[14] = 1;                                            /* version 1 */
    put_le32(trx + 16, 28);                                 /* kernel */
    put_le32(trx + 20, 28 + KLEN);                          /* rootfs */
    for (size_t i = 28; i < TRX_LEN; i++) trx[i] = (uint8_t)(i * 7 + 3);
    put_le32(trx + 8, ~(uint32_t)crc32(0L, trx + 12, TRX_LEN - 12));

    uint8_t *chk = img;
    memcpy(chk, "*#$^", 4);
    put_be32(chk + 4, CHK_LEN);
    chk[9] = 1; chk[10] = 0; chk[11] = 9; chk[12] = 64; chk[13] = 10; chk[14] = 2; chk[15] = 64;
    put_be32(chk + 0x18, TRX_LEN);
    uint32_t ichk = fwhdr_netgear_checksum(trx, TRX_LEN);
    put_be32(chk + 0x10, ichk);
    put_be32(chk + 0x20, ichk);
    memcpy(chk + 0x28, "TEST123_NETGEAR", 15);
    uint8_t hc[CHK_LEN];
    memcpy(hc, chk, CHK_LEN);
    memset(hc + 0x24, 0, 4);
    put_be32(chk + 0x24, fwhdr_netgear_checksum(hc, CHK_LEN));

    fwhdr_t out[4];
    size_t n = 0;
    fwhdr_analyze(img, sizeof(img), out, 4, &n);
    if (n != 2 || strcmp(out[0].format, "NETGEAR CHK") != 0 || strcmp(out[1].format, "TRX v1") != 0 ||
        out[0].integrity != 1 || out[1].integrity != 1 || out[1].num_parts != 2 ||
        out[1].part_offset[0] != CHK_LEN + 28 || out[1].part_length[0] != KLEN ||
        out[1].part_offset[1] != CHK_LEN + 28 + KLEN || out[1].part_length[1] != RLEN) {
        printf("FAIL: test_fwhdr_chk_trx (n=%zu chk='%s' trx='%s')\n", n, n > 0 ? out[0].checks : "", n > 1 ? out[1].checks : "");
        return 1;
    }
    /* one flipped payload byte breaks both checksums */
    img[CHK_LEN + 28 + 100] ^= 0xff;
    n = 0;
    fwhdr_analyze(img, sizeof(img), out, 4, &n);
    if (n != 2 || out[0].integrity != 0 || out[1].integrity != 0 ||
        strstr(out[0].checks, "image checksum MISMATCH") == NULL || strstr(out[1].checks, "CRC32 MISMATCH") == NULL) {
        printf("FAIL: test_fwhdr_chk_trx (corruption not detected)\n");
        return 1;
    }
    printf("PASS: test_fwhdr_chk_trx\n");
    return 0;
}

static int test_fwhdr_uimage(void) {
    uint8_t img[64 + 200];
    memset(img, 0, sizeof(img));
    for (int i = 64; i < 264; i++) img[i] = (uint8_t)(i ^ 0x5a);
    put_be32(img, 0x27051956);
    put_be32(img + 12, 200);
    put_be32(img + 16, 0x80008000);
    put_be32(img + 20, 0x80008000);
    put_be32(img + 24, (uint32_t)crc32(0L, img + 64, 200));
    img[28] = 5; img[29] = 2; img[30] = 2; img[31] = 1;                 /* Linux, ARM, kernel, gzip */
    memcpy(img + 32, "Linux-2.6.36", 12);
    uint8_t hc[64];
    memcpy(hc, img, 64);
    memset(hc + 4, 0, 4);
    put_be32(img + 4, (uint32_t)crc32(0L, hc, 64));

    fwhdr_t out[2];
    size_t n = 0;
    fwhdr_analyze(img, sizeof(img), out, 2, &n);
    if (n != 1 || strcmp(out[0].format, "uImage") != 0 || out[0].integrity != 1 ||
        strstr(out[0].summary, "Linux-2.6.36") == NULL || strstr(out[0].summary, "ARM Linux kernel, gzip") == NULL ||
        strstr(out[0].checks, "data CRC OK") == NULL) {
        printf("FAIL: test_fwhdr_uimage (n=%zu '%s')\n", n, n ? out[0].summary : "");
        return 1;
    }
    img[100] ^= 1;
    n = 0;
    fwhdr_analyze(img, sizeof(img), out, 2, &n);
    if (n != 1 || out[0].integrity != 0 || strstr(out[0].checks, "data CRC MISMATCH") == NULL) {
        printf("FAIL: test_fwhdr_uimage (data corruption not detected)\n");
        return 1;
    }
    /* a stray magic with no valid header CRC is not reported */
    uint8_t junk[128];
    memset(junk, 0xAA, sizeof(junk));
    put_be32(junk + 10, 0x27051956);
    n = 99;
    fwhdr_analyze(junk, sizeof(junk), out, 2, &n);
    if (n != 0) { printf("FAIL: test_fwhdr_uimage (stray magic reported)\n"); return 1; }
    printf("PASS: test_fwhdr_uimage\n");
    return 0;
}

/* ── Binary review: imports decide what an executable can do ── */
static size_t build_elf_imports(uint8_t *b, size_t cap, int is64, const char *const *names, size_t n, size_t pad_to, uint16_t e_type) {
    memset(b, 0, cap);
    uint8_t strtab[512];
    size_t sl = 1;
    strtab[0] = 0;
    for (size_t i = 0; i < n; i++) { size_t l = strlen(names[i]); memcpy(strtab + sl, names[i], l + 1); sl += l + 1; }

    size_t dyn_off = is64 ? 256 : 128, str_off = is64 ? 320 : 160;
    size_t total = str_off + sl;
    if (pad_to > total) total = pad_to;
    if (total > cap) return 0;
    uint64_t base = 0x400000;

    b[0] = 0x7f; b[1] = 'E'; b[2] = 'L'; b[3] = 'F';
    b[4] = is64 ? 2 : 1; b[5] = 1; b[6] = 1;
    b[16] = (uint8_t)e_type; b[17] = (uint8_t)(e_type >> 8);
    b[18] = is64 ? 62 : 40;
    b[20] = 1;
    memcpy(b + str_off, strtab, sl);
    if (is64) {
        b[32] = 64;                                         /* e_phoff */
        b[54] = 56; b[56] = 2;                              /* phentsize, phnum */
        uint8_t *p = b + 64;
        put_le32(p, 1); put_le32(p + 4, 5);                 /* PT_LOAD, R+X */
        put_le32(p + 16, (uint32_t)base); put_le32(p + 32, (uint32_t)total);
        p += 56;
        put_le32(p, 2);                                     /* PT_DYNAMIC */
        put_le32(p + 8, (uint32_t)dyn_off); put_le32(p + 16, (uint32_t)(base + dyn_off)); put_le32(p + 32, 48);
        uint8_t *d = b + dyn_off;
        put_le32(d, 5);  put_le32(d + 8, (uint32_t)(base + str_off));      /* DT_STRTAB */
        put_le32(d + 16, 10); put_le32(d + 24, (uint32_t)sl);              /* DT_STRSZ */
    } else {
        b[28] = 52;
        b[42] = 32; b[44] = 2;
        uint8_t *p = b + 52;
        put_le32(p, 1); put_le32(p + 8, (uint32_t)base); put_le32(p + 16, (uint32_t)total); put_le32(p + 24, 5);
        p += 32;
        put_le32(p, 2); put_le32(p + 4, (uint32_t)dyn_off); put_le32(p + 8, (uint32_t)(base + dyn_off)); put_le32(p + 16, 24);
        uint8_t *d = b + dyn_off;
        put_le32(d, 5);  put_le32(d + 4, (uint32_t)(base + str_off));
        put_le32(d + 8, 10); put_le32(d + 12, (uint32_t)sl);
    }
    return total;
}

static int review(const char *path, int is64, const char *const *names, size_t n, size_t pad, uint16_t etype, elf_info_t *info) {
    static uint8_t buf[300 * 1024];
    size_t len = build_elf_imports(buf, sizeof(buf), is64, names, n, pad, etype);
    if (len == 0 || elf_parse_buf(buf, len, info) != 0) return -1;
    snprintf(info->path, sizeof(info->path), "%s", path);
    elf_review(buf, len, info);
    return 0;
}

static int test_binary_review(void) {
    static const char *const shell[] = { "socket", "bind", "listen", "accept", "dup2", "execl", "puts" };
    static const char *const cmdsrv[] = { "socket", "bind", "listen", "accept", "system" };
    static const char *const benign[] = { "puts", "printf" };
    static const char *const sysonly[] = { "puts", "system" };
    elf_info_t e = {0};

    if (review("usr/bin/shellback", 1, shell, 7, 0, 2, &e) != 0 || e.risk != 3 || strstr(e.risk_note, "bind-shell") == NULL) {
        printf("FAIL: test_binary_review (bind shell not HIGH: risk=%d)\n", e.risk); return 1;
    }
    if (review("usr/bin/shellback", 0, shell, 7, 0, 2, &e) != 0 || e.risk != 3) {
        printf("FAIL: test_binary_review (32-bit bind shell not HIGH: risk=%d)\n", e.risk); return 1;
    }
    if (review("usr/sbin/dropbear", 1, shell, 7, 0, 2, &e) != 0 || e.risk != 2 || strstr(e.risk_note, "remote access service") == NULL) {
        printf("FAIL: test_binary_review (known service not MEDIUM)\n"); return 1;
    }
    if (review("usr/sbin/bigdaemon", 1, shell, 7, 200 * 1024, 2, &e) != 0 || e.risk >= 3) {
        printf("FAIL: test_binary_review (full-size daemon flagged as bind shell)\n"); return 1;
    }
    if (review("bin/wget", 1, shell, 7, 0, 2, &e) != 0 || e.risk != 0) {
        printf("FAIL: test_binary_review (client flagged)\n"); return 1;
    }
    if (review("usr/sbin/httpd", 1, cmdsrv, 5, 0, 2, &e) != 0 || e.risk != 2 || strstr(e.risk_note, "command-injection") == NULL) {
        printf("FAIL: test_binary_review (system() server not MEDIUM)\n"); return 1;
    }
    if (review("usr/bin/hello", 1, benign, 2, 0, 2, &e) != 0 || e.risk != 0 || e.caps != 0) {
        printf("FAIL: test_binary_review (benign flagged)\n"); return 1;
    }
    if (review("usr/bin/tool", 1, sysonly, 2, 0, 2, &e) != 0 || e.risk != 1) {
        printf("FAIL: test_binary_review (system() not LOW)\n"); return 1;
    }
    if (review("bin/busybox", 1, shell, 7, 0, 2, &e) != 0 || e.risk != 0) {
        printf("FAIL: test_binary_review (busybox flagged)\n"); return 1;
    }
    if (review("lib/libc.so", 1, shell, 7, 0, 3, &e) != 0 || e.risk != 0 || e.caps != 0) {
        printf("FAIL: test_binary_review (shared object reviewed)\n"); return 1;
    }
    printf("PASS: test_binary_review\n");
    return 0;
}

/* ── Secrets: false positives seen in the Netgear R7000 and IoTGoat scans ── */
static int test_secrets_netgear_regressions(void) {
    /* JS member access and UI label text */
    if (count_secrets("var password=cf.sysDNSPassword_Netgear.value;", 0, PASSWORD) != 0 ||
        count_secrets("parent.l2tp_password=cf.l2tp_passwd.value;", 0, PASSWORD) != 0 ||
        count_secrets("bh_new_password=\"Nuova password\"\n", 0, PASSWORD) != 0 ||
        count_secrets("password=getPassword()\n", 0, PASSWORD) != 0) {
        printf("FAIL: test_secrets_netgear_regressions (code or label treated as a password)\n"); return 1;
    }
    /* web UI files skip keyword patterns entirely */
    if (count_secrets("password=hunter2hunter2", SECRETS_F_WEBUI, PASSWORD) != 0) {
        printf("FAIL: test_secrets_netgear_regressions (keyword matched in web UI file)\n"); return 1;
    }
    /* MD5 of "password" is a default credential, not just "a password" */
    secret_finding_t f[4];
    size_t n = 0;
    const char *amule = "ECPort=4712\nECPassword=5f4dcc3b5aa765d61d8327deb882cf99\nUPnP=0\n";
    secrets_scan_ex((const uint8_t *)amule, strlen(amule), f, 4, &n, 0);
    if (n != 1 || f[0].type != DEFAULT_CREDENTIAL || f[0].confidence < 0.9f || f[0].severity != SECRET_SEV_HIGH || strstr(f[0].description, "MD5 of \"password\"") == NULL) {
        printf("FAIL: test_secrets_netgear_regressions (default MD5 hash not recognised, n=%zu)\n", n); return 1;
    }
    const char *other = "password=0123456789abcdef0123456789abcdef\n";
    secrets_scan_ex((const uint8_t *)other, strlen(other), f, 4, &n, 0);
    if (n != 1 || strstr(f[0].description, "Unsalted MD5") == NULL) {
        printf("FAIL: test_secrets_netgear_regressions (generic MD5 hash not recognised)\n"); return 1;
    }
    /* AWS key ids sit on word boundaries: this one is inside a word list in libunistring */
    if (count_secrets("IMMUINGWAZININGUINSECTINSIDEISAKIAISSHARITALICIYANNAJOINED", 0, AWS_KEY) != 0 ||
        count_secrets("key=AKIAIOSFODNN7EXAMPLE\n", 0, AWS_KEY) != 1 ||
        count_secrets("key=AKIAIOSFODNN7EXAMPLE\n", SECRETS_F_BINARY, AWS_KEY) != 0) {
        printf("FAIL: test_secrets_netgear_regressions (AWS key boundaries)\n"); return 1;
    }
    /* group/passwd entries are not credentials; a hash or a literal password is */
    if (count_secrets("admin:x:0:\nadmin:*:1:2\nadmin::3\n", 0, HARDCODED_CRED) != 0 ||
        count_secrets("admin:$1$abc$0123456789abcdefghijkl:0:0:Admin:/root:/bin/ash\n", 0, PASSWORD_HASH) != 1) {
        printf("FAIL: test_secrets_netgear_regressions (admin entries)\n"); return 1;
    }
    printf("PASS: test_secrets_netgear_regressions\n");
    return 0;
}

/* ── Filesystems: JFFS2 (native), CramFS, UBI, and the optional codecs ── */
static int file_is(const char *dir, const char *rel, const void *want, size_t n) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/%s", dir, rel);
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    uint8_t buf[4096];
    size_t got = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    return got == n && memcmp(buf, want, n) == 0;
}

static int check_jffs2_fixture(const char *name, const uint8_t *img, size_t len, int be) {
    uint8_t buf[2048];
    memset(buf, 0xAA, 50);
    memcpy(buf + 50, img, len);
    memset(buf + 50 + len, 0xFF, 200);
    size_t total = 50 + len + 200;

    finding_t fs[8];
    size_t nf = 0;
    identify_scan(buf, total, fs, 8, &nf);
    int found = 0;
    for (size_t i = 0; i < nf; i++)
        if (fs[i].offset == 50 && fs[i].type == (be ? SIG_JFFS2_BE : SIG_JFFS2_LE) && fs[i].confidence >= 0.99f) found = 1;
    if (!found) { printf("FAIL: test_jffs2_extract (%s: real node not recognised, CRC rule wrong?)\n", name); return 1; }

    char base[] = "/tmp/automata_jffs2_XXXXXX";
    if (mkdtemp(base) == NULL) return 1;
    char out[600];
    snprintf(out, sizeof(out), "%s/out", base);
    size_t span = 0, files = 0, unsup = 99;
    int rc = jffs2_extract(buf, total, 50, be, out, &span, &files, &unsup);

    char motd[30 * 25 + 1] = "";
    for (int i = 0; i < 30; i++) strcat(motd, "automata jffs2 test line\n");
    const char *passwd = "root:x:0:0:root:/root:/bin/ash\n";
    int ok = rc == 0 && files == 4 && unsup == 0 && span > 0 &&
             file_is(out, "etc/passwd", passwd, strlen(passwd)) &&
             file_is(out, "etc/motd", motd, strlen(motd));
    char linkpath[700], target[64] = "";
    snprintf(linkpath, sizeof(linkpath), "%s/bin/sh", out);
    ssize_t tl = readlink(linkpath, target, sizeof(target) - 1);
    if (tl > 0) target[tl] = '\0';
    ok = ok && strcmp(target, "/bin/ash") == 0;
    struct stat st;
    char blob[700];
    snprintf(blob, sizeof(blob), "%s/bin/blob.bin", out);
    ok = ok && stat(blob, &st) == 0 && st.st_size == 200;
    rm_rf(base);
    if (!ok) { printf("FAIL: test_jffs2_extract (%s: rc=%d files=%zu unsupported=%zu)\n", name, rc, files, unsup); return 1; }
    return 0;
}

static int test_jffs2_extract(void) {
    if (check_jffs2_fixture("LE zlib+none", fx_jffs2_le, sizeof(fx_jffs2_le), 0)) return 1;
    if (check_jffs2_fixture("BE zlib+none", fx_jffs2_be, sizeof(fx_jffs2_be), 1)) return 1;
    if (check_jffs2_fixture("LE rtime", fx_jffs2_rtime, sizeof(fx_jffs2_rtime), 0)) return 1;
    printf("PASS: test_jffs2_extract\n");
    return 0;
}

static uint32_t jt_crc(const uint8_t *p, size_t n) { return ~(uint32_t)crc32(0xFFFFFFFFUL, p, (uInt)n); }
static size_t jt_dirent(uint8_t *b, uint32_t pino, uint32_t ino, uint32_t ver, uint8_t type, const char *name) {
    size_t nl = strlen(name), tot = 40 + nl;
    memset(b, 0, (tot + 3) & ~3u);
    b[0] = 0x85; b[1] = 0x19; b[2] = 0x01; b[3] = 0xE0;
    put_le32(b + 4, (uint32_t)tot);
    put_le32(b + 8, jt_crc(b, 8));
    put_le32(b + 12, pino); put_le32(b + 16, ver); put_le32(b + 20, ino);
    b[28] = (uint8_t)nl; b[29] = type;
    memcpy(b + 40, name, nl);
    put_le32(b + 32, jt_crc(b, 32));
    put_le32(b + 36, jt_crc(b + 40, nl));
    return (tot + 3) & ~3u;
}
static size_t jt_inode(uint8_t *b, uint32_t ino, uint32_t ver, uint32_t mode, const char *data) {
    size_t dl = strlen(data), tot = 68 + dl;
    memset(b, 0, (tot + 3) & ~3u);
    b[0] = 0x85; b[1] = 0x19; b[2] = 0x02; b[3] = 0xE0;
    put_le32(b + 4, (uint32_t)tot);
    put_le32(b + 8, jt_crc(b, 8));
    put_le32(b + 12, ino); put_le32(b + 16, ver); put_le32(b + 20, mode);
    put_le32(b + 28, (uint32_t)dl); put_le32(b + 48, (uint32_t)dl); put_le32(b + 52, (uint32_t)dl);
    memcpy(b + 68, data, dl);
    put_le32(b + 60, jt_crc(b + 68, dl));
    put_le32(b + 64, jt_crc(b, 60));
    return (tot + 3) & ~3u;
}

/* A hostile image must not write outside the output directory, neither through ".." and "/" in names
 * nor through a symlink that a later entry claims as its parent directory. */
static int test_jffs2_hostile(void) {
    char base[] = "/tmp/automata_jhost_XXXXXX";
    if (mkdtemp(base) == NULL) return 1;
    char target[700], out[700], evil[700];
    snprintf(target, sizeof(target), "%s/target", base);
    snprintf(out, sizeof(out), "%s/out", base);
    snprintf(evil, sizeof(evil), "%s/evil", base);
    mkdir(target, 0755);

    static uint8_t img[4096];
    size_t p = 0;
    p += jt_dirent(img + p, 1, 2, 1, 8, "../evil");     p += jt_inode(img + p, 2, 1, 0100644, "EVIL");
    p += jt_dirent(img + p, 1, 3, 1, 8, "a/b");         p += jt_inode(img + p, 3, 1, 0100644, "EVIL2");
    p += jt_dirent(img + p, 1, 4, 1, 10, "lnk");        p += jt_inode(img + p, 4, 1, 0120777, target);
    p += jt_dirent(img + p, 4, 5, 1, 8, "pwned");       p += jt_inode(img + p, 5, 1, 0100644, "EVIL3");
    p += jt_dirent(img + p, 1, 6, 1, 8, "ok");          p += jt_inode(img + p, 6, 1, 0100644, "fine");

    size_t span = 0, files = 0, unsup = 0;
    int rc = jffs2_extract(img, p, 0, 0, out, &span, &files, &unsup);
    char tp[800], okp[800];
    snprintf(tp, sizeof(tp), "%s/pwned", target);
    snprintf(okp, sizeof(okp), "%s/ok", out);
    struct stat st;
    int escaped = stat(evil, &st) == 0 || stat(tp, &st) == 0;
    int ok_written = file_is(out, "ok", "fine", 4);
    (void)okp;
    rm_rf(base);
    if (rc != 0 || escaped || !ok_written) {
        printf("FAIL: test_jffs2_hostile (rc=%d escaped=%d ok_written=%d)\n", rc, escaped, ok_written);
        return 1;
    }
    printf("PASS: test_jffs2_hostile\n");
    return 0;
}

static int test_cramfs(void) {
    uint8_t buf[8192];
    memset(buf, 0xAA, 100);
    memset(buf + 100, 0, 4096);
    memcpy(buf + 100, fx_cramfs, sizeof(fx_cramfs));
    memset(buf + 100 + 4096, 0xAA, 64);
    size_t total = 100 + 4096 + 64;

    if (cramfs_size(buf, total, 100) != 4096) { printf("FAIL: test_cramfs (size from header)\n"); return 1; }
    finding_t fs[4];
    size_t nf = 0;
    identify_scan(buf, total, fs, 4, &nf);
    if (nf != 1 || fs[0].type != SIG_CRAMFS || fs[0].offset != 100 || fs[0].length != 4096) {
        printf("FAIL: test_cramfs (identify: n=%zu)\n", nf);
        return 1;
    }
    if (!cramfs_available()) { printf("PASS: test_cramfs (extraction skipped: fsck.cramfs not installed)\n"); return 0; }

    char base[] = "/tmp/automata_cramfs_XXXXXX";
    if (mkdtemp(base) == NULL) return 1;
    char out[600];
    snprintf(out, sizeof(out), "%s/out", base);
    int rc = cramfs_extract(buf, total, 100, out);
    int ok = rc == 0 && file_is(out, "etc/passwd", "cramfs test passwd\n", 19);
    rm_rf(base);
    if (!ok) { printf("FAIL: test_cramfs (extract rc=%d)\n", rc); return 1; }
    printf("PASS: test_cramfs\n");
    return 0;
}

static int test_ubi_header(void) {
    uint8_t buf[256];
    memset(buf, 0xFF, sizeof(buf));
    memcpy(buf + 32, fx_ubi_ec, 64);                    /* first 64 bytes of a real ubinize image */
    finding_t fs[4];
    size_t nf = 0;
    identify_scan(buf, sizeof(buf), fs, 4, &nf);
    if (nf != 1 || fs[0].type != SIG_UBI || fs[0].confidence < 0.99f || fs[0].offset != 32) {
        printf("FAIL: test_ubi_header (n=%zu)\n", nf);
        return 1;
    }
    buf[32 + 20] ^= 1;                                  /* corrupt data_offset: header CRC no longer matches */
    nf = 0;
    identify_scan(buf, sizeof(buf), fs, 4, &nf);
    for (size_t i = 0; i < nf; i++)
        if (fs[i].type == SIG_UBI && fs[i].confidence >= IDENTIFY_MIN_CONFIDENCE) {
            printf("FAIL: test_ubi_header (corrupt header accepted)\n");
            return 1;
        }
    printf("PASS: test_ubi_header\n");
    return 0;
}

static int extract_roundtrip(const char *label, const uint8_t *comp, size_t clen, const char *want_type, const char *plain, size_t plen) {
    uint8_t img[4096];
    memset(img, 0xAA, sizeof(img));
    if (300 + clen + 100 > sizeof(img)) return 1;
    memcpy(img + 300, comp, clen);
    char dir[] = "/tmp/automata_codec_XXXXXX";
    if (mkdtemp(dir) == NULL) return 1;
    extract_result_t res[4];
    size_t n = 0;
    extract_all(img, 300 + clen + 100, dir, res, 4, &n);
    int ok = n == 1 && res[0].offset == 300 && strcmp(res[0].type, want_type) == 0 && res[0].decompressed == plen;
    if (ok) {
        FILE *f = fopen(res[0].path, "rb");
        uint8_t back[2048] = {0};
        size_t got = f ? fread(back, 1, sizeof(back), f) : 0;
        if (f) fclose(f);
        ok = got == plen && memcmp(back, plain, plen) == 0;
        unlink(res[0].path);
    }
    rmdir(dir);
    if (!ok) { printf("FAIL: test_codecs (%s: n=%zu)\n", label, n); return 1; }
    return 0;
}

static int test_codecs(void) {
    char plain[1200];
    for (size_t i = 0; i < sizeof(plain); i++) plain[i] = "root:x:0:0 password=SuperSecret123\n"[i % 35];
    int tested = 0;
#ifdef HAVE_BZIP2
    {
        uint8_t c[2048];
        unsigned int cl = sizeof(c);
        if (BZ2_bzBuffToBuffCompress((char *)c, &cl, plain, sizeof(plain), 9, 0, 30) != BZ_OK ||
            extract_roundtrip("bzip2", c, cl, "bzip2", plain, sizeof(plain))) return 1;
        tested++;
    }
#endif
#ifdef HAVE_ZSTD
    {
        uint8_t c[2048];
        size_t cl = ZSTD_compress(c, sizeof(c), plain, sizeof(plain), 3);
        if (ZSTD_isError(cl) || extract_roundtrip("zstd", c, cl, "zstd", plain, sizeof(plain))) return 1;
        tested++;
    }
#endif
#ifdef HAVE_LZ4
    {
        uint8_t c[2048];
        size_t cl = LZ4F_compressFrame(c, sizeof(c), plain, sizeof(plain), NULL);
        if (LZ4F_isError(cl) || extract_roundtrip("lz4", c, cl, "lz4", plain, sizeof(plain))) return 1;
        tested++;
    }
#endif
    printf("PASS: test_codecs (%d of 3 optional codecs compiled in)\n", tested);
    return 0;
}

/* ── Credential classification, severity, evidence and de-duplication keys ── */
static int first_secret(const char *text, unsigned flags, secret_type_t type, secret_finding_t *out) {
    secret_finding_t f[16];
    size_t n = 0;
    secrets_scan_ex((const uint8_t *)text, strlen(text), f, 16, &n, flags);
    for (size_t i = 0; i < n; i++) if (f[i].type == type) { *out = f[i]; return 1; }
    return 0;
}

static int test_secrets_classification(void) {
    secret_finding_t f;

    /* the PPPoE branch of OpenWrt's config_generate: template values, not an exposed credential */
    if (!first_secret("\tset network.$1.username='username'\n\tset network.$1.password='password'\n", 0, PLACEHOLDER_CREDENTIAL, &f) ||
        f.severity != SECRET_SEV_LOW || f.confidence < 0.9f) {
        printf("FAIL: test_secrets_classification (placeholder password)\n"); return 1;
    }
    if (!first_secret("password=admin\n", 0, DEFAULT_CREDENTIAL, &f) || f.severity != SECRET_SEV_MEDIUM) {
        printf("FAIL: test_secrets_classification (default password)\n"); return 1;
    }
    /* plaintext: high impact, modest confidence, and the evidence never echoes the secret */
    if (!first_secret("wifi password=hunter2hunter2\n", 0, PASSWORD, &f) || f.severity != SECRET_SEV_HIGH ||
        f.confidence > 0.7f || strstr(f.evidence, "value_length=14") == NULL || strstr(f.evidence, "hunter2hunter2") != NULL) {
        printf("FAIL: test_secrets_classification (plaintext password evidence: '%s')\n", f.evidence); return 1;
    }

    /* a shadow file: hashes are PASSWORD_HASH, locked and placeholder entries are ignored */
    const char *shadow =
        "root:$1$xyz$abcdefghijklmnopqrstuv:17000:0:99999:7:::\n"
        "daemon:*:17000:0:99999:7:::\n"
        "iotgoatuser:$1$abc$ABCDEFGHIJKLMNOPQRSTUV:17000:0:99999:7:::\n"
        "bob:$2y$10$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0:17000:0:99999:7:::\n"
        "locked:!$1$aaaa$bbbbbbbbbbbbbbbbbbbbbb:17000:0:99999:7:::\n";
    secret_finding_t fs[16];
    size_t n = 0;
    secrets_scan_ex((const uint8_t *)shadow, strlen(shadow), fs, 16, &n, 0);
    int md5 = 0, bcrypt = 0;
    for (size_t i = 0; i < n; i++) {
        if (fs[i].type != PASSWORD_HASH) continue;
        if (strstr(fs[i].description, "MD5-crypt password hash for account") && fs[i].severity == SECRET_SEV_MEDIUM &&
            strstr(fs[i].evidence, "password_recovered=false")) md5++;
        if (strstr(fs[i].description, "bcrypt") && fs[i].severity == SECRET_SEV_LOW) bcrypt++;
    }
    if (n != 3 || md5 != 2 || bcrypt != 1) {
        printf("FAIL: test_secrets_classification (shadow: n=%zu md5=%d bcrypt=%d)\n", n, md5, bcrypt); return 1;
    }
    /* identical hash in two files shares a fingerprint, a different hash does not */
    secret_finding_t a, b, c;
    if (!first_secret("root:$1$xyz$abcdefghijklmnopqrstuv:0:0:root:/root:/bin/ash\n", 0, PASSWORD_HASH, &a) ||
        !first_secret("root:$1$xyz$abcdefghijklmnopqrstuv:17000:0:99999:7:::\n", 0, PASSWORD_HASH, &b) ||
        !first_secret("root:$1$xyz$ZZZZZZZZZZZZZZZZZZZZZZ:0:0:root:/root:/bin/ash\n", 0, PASSWORD_HASH, &c) ||
        a.fingerprint == 0 || a.fingerprint != b.fingerprint || a.fingerprint == c.fingerprint) {
        printf("FAIL: test_secrets_classification (fingerprints)\n"); return 1;
    }
    /* empty password fields */
    if (!first_secret("root::0:0:root:/root:/bin/ash\n", 0, EMPTY_PASSWORD, &f) || f.severity != SECRET_SEV_CRITICAL ||
        !first_secret("guest::1000:1000:Guest:/home/guest:/bin/sh\n", 0, EMPTY_PASSWORD, &f) || f.severity != SECRET_SEV_HIGH ||
        first_secret("admin::3:\nwheel::10:root,bob\n", 0, EMPTY_PASSWORD, &f)) {
        printf("FAIL: test_secrets_classification (empty password / group lines)\n"); return 1;
    }
    /* the same PEM key with different line endings fingerprints identically */
    const char *k1 = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\nAAAA\n-----END RSA PRIVATE KEY-----\n";
    const char *k2 = "-----BEGIN RSA PRIVATE KEY-----\r\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\r\nAAAA\r\n-----END RSA PRIVATE KEY-----\r\n";
    if (!first_secret(k1, 0, PRIVATE_KEY, &a) || !first_secret(k2, 0, PRIVATE_KEY, &b) || a.fingerprint == 0 || a.fingerprint != b.fingerprint ||
        a.severity != SECRET_SEV_HIGH) {
        printf("FAIL: test_secrets_classification (pem fingerprint)\n"); return 1;
    }
    printf("PASS: test_secrets_classification\n");
    return 0;
}

/* ── Scan limits, determinism, and evidence correlation ── */
static int test_tree_limits(void) {
    char root[] = "/tmp/automata_lim_XXXXXX";
    if (mkdtemp(root) == NULL) return 1;
    for (int i = 0; i < 6; i++) {
        char rel[32];
        snprintf(rel, sizeof(rel), "etc/f%d.txt", i);
        put_file(root, rel, "hello world\n", 12);
    }
    uint8_t big[600];
    memset(big, 'a', sizeof(big));
    put_file(root, "etc/big.txt", big, sizeof(big));

    secret_finding_t sec[8];
    component_t comps[8];
    elf_info_t elfs[8];
    tree_results_t tr;
    tree_limits_t lim;
    int bad = 0;

    tree_limits_default(&lim);                       /* max_files */
    lim.max_files = 3;
    memset(&tr, 0, sizeof(tr));
    tr.secrets = sec; tr.max_secrets = 8; tr.components = comps; tr.max_components = 8; tr.elfs = elfs; tr.max_elfs = 8;
    tree_scan(root, root, &lim, &tr);
    if (tr.files_scanned > 3 || !tr.truncated) { printf("FAIL: test_tree_limits (max_files: scanned=%zu truncated=%d)\n", tr.files_scanned, tr.truncated); bad = 1; }

    tree_limits_default(&lim);                       /* max_file_size */
    lim.max_file_size = 100;
    memset(&tr, 0, sizeof(tr));
    tr.secrets = sec; tr.max_secrets = 8; tr.components = comps; tr.max_components = 8; tr.elfs = elfs; tr.max_elfs = 8;
    tree_scan(root, root, &lim, &tr);
    if (tr.files_skipped != 1 || tr.files_scanned != 6) { printf("FAIL: test_tree_limits (max_file_size: scanned=%zu skipped=%zu)\n", tr.files_scanned, tr.files_skipped); bad = 1; }

    tree_limits_default(&lim);                       /* byte budget */
    lim.max_total_bytes = 30;
    memset(&tr, 0, sizeof(tr));
    tr.secrets = sec; tr.max_secrets = 8; tr.components = comps; tr.max_components = 8; tr.elfs = elfs; tr.max_elfs = 8;
    tree_scan(root, root, &lim, &tr);
    if (!tr.truncated || tr.bytes_total > 30) { printf("FAIL: test_tree_limits (byte budget: total=%llu truncated=%d)\n", (unsigned long long)tr.bytes_total, tr.truncated); bad = 1; }

    rm_rf(root);
    if (bad) return 1;
    printf("PASS: test_tree_limits\n");
    return 0;
}

static int test_tree_deterministic(void) {
    char root[] = "/tmp/automata_det_XXXXXX";
    if (mkdtemp(root) == NULL) return 1;
    const char *shadow = "root:$1$xyz$abcdefghijklmnopqrstuv:17000:0:99999:7:::\n";
    put_file(root, "etc/shadow", shadow, strlen(shadow));
    put_file(root, "etc/shadow.bak", shadow, strlen(shadow));
    put_file(root, "etc/a.conf", "password=hunter2hunter2\n", 24);
    put_file(root, "etc/z.conf", "token=0123456789abcdef0123\n", 26);
    put_file(root, "usr/lib/opkg/status", "Package: foo\nVersion: 1.2-1\n\nPackage: bar\nVersion: 3.4-2\n", 56);

    secret_finding_t s1[16], s2[16];
    component_t c1[16], c2[16];
    elf_info_t e[4];
    tree_results_t t1, t2;
    memset(&t1, 0, sizeof(t1)); memset(&t2, 0, sizeof(t2));
    memset(s1, 0, sizeof(s1)); memset(s2, 0, sizeof(s2)); memset(c1, 0, sizeof(c1)); memset(c2, 0, sizeof(c2));
    t1.secrets = s1; t1.max_secrets = 16; t1.components = c1; t1.max_components = 16; t1.elfs = e; t1.max_elfs = 4;
    t2.secrets = s2; t2.max_secrets = 16; t2.components = c2; t2.max_components = 16; t2.elfs = e; t2.max_elfs = 4;
    tree_scan(root, root, NULL, &t1);
    tree_scan(root, root, NULL, &t2);
    int same = t1.num_secrets == t2.num_secrets && t1.num_components == t2.num_components && t1.num_secrets >= 4;
    for (size_t i = 0; same && i < t1.num_secrets; i++)
        same = strcmp(s1[i].source, s2[i].source) == 0 && s1[i].offset == s2[i].offset && s1[i].fingerprint == s2[i].fingerprint &&
               s1[i].type == s2[i].type && strcmp(s1[i].evidence, s2[i].evidence) == 0;
    for (size_t i = 0; same && i < t1.num_components; i++)
        same = strcmp(c1[i].name, c2[i].name) == 0 && strcmp(c1[i].version, c2[i].version) == 0;
    rm_rf(root);
    if (!same) { printf("FAIL: test_tree_deterministic (two scans of the same tree differ)\n"); return 1; }
    printf("PASS: test_tree_deterministic\n");
    return 0;
}

/* A flagged binary is tied to the package database and to the init script that starts it. */
static int test_binary_correlation(void) {
    static uint8_t elf[8192];
    static const char *const names[] = { "socket", "bind", "listen", "accept", "dup2", "execl" };
    size_t len = build_elf_imports(elf, sizeof(elf), 1, names, 6, 0, 2);

    char root[] = "/tmp/automata_corr_XXXXXX";
    if (mkdtemp(root) == NULL || len == 0) return 1;
    put_file(root, "usr/bin/svcd", elf, len);
    put_file(root, "etc/init.d/svcd", "#!/bin/sh /etc/rc.common\nstart() {\n\t/usr/bin/svcd &\n}\n", 54);
    put_file(root, "etc/init.d/other", "start() { echo svcdaemon is not it; }\n", 38);
    put_file(root, "usr/lib/opkg/status", "Package: svcd\nVersion: 0.1-1\nStatus: install user installed\n", 59);

    elf_info_t elfs[4];
    component_t comps[8];
    secret_finding_t sec[4];
    tree_results_t tr;
    memset(&tr, 0, sizeof(tr));
    tr.elfs = elfs; tr.max_elfs = 4; tr.components = comps; tr.max_components = 8; tr.secrets = sec; tr.max_secrets = 4;
    tree_scan(root, root, NULL, &tr);
    int ok = tr.num_elfs == 1 && elfs[0].risk == 3 && strlen(elfs[0].sha256) == 64 && elfs[0].file_size == len &&
             strstr(elfs[0].startup_ref, "etc/init.d/svcd") != NULL && strstr(elfs[0].startup_ref, "other") == NULL &&
             strstr(elfs[0].pkg_ref, "svcd 0.1") != NULL && strstr(elfs[0].imports, "listen") != NULL;
    rm_rf(root);
    if (!ok) {
        printf("FAIL: test_binary_correlation (elfs=%zu risk=%d startup='%s' pkg='%s')\n", tr.num_elfs, tr.num_elfs ? elfs[0].risk : -1,
               tr.num_elfs ? elfs[0].startup_ref : "", tr.num_elfs ? elfs[0].pkg_ref : "");
        return 1;
    }
    printf("PASS: test_binary_correlation\n");
    return 0;
}


static int test_extraction_notes(void) {
    uint8_t img[512];
    memset(img, 0xAA, sizeof(img));
    make_squashfs_sb(img + 64, 200);                   /* valid superblock, no real filesystem behind it */
    char dir[] = "/tmp/automata_notes_XXXXXX";
    if (mkdtemp(dir) == NULL) return 1;
    extract_result_t res[4];
    extract_note_t notes[4];
    size_t n = 0, nn = 0;
    extract_all_ex(img, sizeof(img), dir, res, 4, &n, notes, 4, &nn);
    rm_rf(dir);
    if (n != 0 || nn != 1 || strcmp(notes[0].type, "squashfs") != 0 || notes[0].offset != 64 || notes[0].note[0] == '\0') {
        printf("FAIL: test_extraction_notes (extracted=%zu notes=%zu)\n", n, nn);
        return 1;
    }
    printf("PASS: test_extraction_notes\n");
    return 0;
}

/* ── Report: terminal sections and JSON structure ── */
static int test_report_sections_and_json(void) {
    secret_finding_t sec[3];
    memset(sec, 0, sizeof(sec));
    for (int i = 0; i < 2; i++) {
        sec[i].type = PASSWORD_HASH; sec[i].severity = SECRET_SEV_MEDIUM; sec[i].confidence = 0.95f;
        snprintf(sec[i].description, sizeof(sec[i].description), "MD5-crypt password hash for account 'root'");
        snprintf(sec[i].evidence, sizeof(sec[i].evidence), "account=root algorithm=MD5-crypt password_recovered=false");
        snprintf(sec[i].context, sizeof(sec[i].context), "SUPERSECRETCONTEXT");
        sec[i].fingerprint = 0x1122334455667788ULL;
        snprintf(sec[i].source, sizeof(sec[i].source), i == 0 ? "etc/shadow" : "etc/shadow.bak");
    }
    sec[2].type = CERTIFICATE; sec[2].confidence = 0.9f; snprintf(sec[2].description, sizeof(sec[2].description), "X.509 Certificate");
    snprintf(sec[2].source, sizeof(sec[2].source), "etc/ssl/ca.pem");

    component_t comps[4];
    memset(comps, 0, sizeof(comps));
    strcpy(comps[0].name, "dnsmasq"); strcpy(comps[0].version, "2.73"); strcpy(comps[0].source, "opkg");
    strcpy(comps[1].name, "kmod-a"); strcpy(comps[1].version, "4.9.152"); strcpy(comps[1].source, "opkg");
    strcpy(comps[2].name, "kmod-b"); strcpy(comps[2].version, "4.9.152"); strcpy(comps[2].source, "opkg");

    cve_entry_t cves[1];
    size_t ncve = 0;
    cve_check(&comps[0], 1, cves, 1, &ncve);

    elf_info_t elfs[1];
    memset(elfs, 0, sizeof(elfs));
    elfs[0].kind = ELF_KIND_EXEC; elfs[0].e_machine = 40; elfs[0].risk = 3; elfs[0].caps = ELFCAP_LISTEN | ELFCAP_ACCEPT;
    snprintf(elfs[0].path, sizeof(elfs[0].path), "usr/bin/shellback");
    snprintf(elfs[0].risk_note, sizeof(elfs[0].risk_note), "suspected bind-shell behaviour");
    snprintf(elfs[0].imports, sizeof(elfs[0].imports), "bind, listen");
    snprintf(elfs[0].sha256, sizeof(elfs[0].sha256), "%064d", 7);
    elfs[0].file_size = 1234;
    snprintf(elfs[0].pkg_ref, sizeof(elfs[0].pkg_ref), "shellback 0.1 (package database)");
    snprintf(elfs[0].startup_ref, sizeof(elfs[0].startup_ref), "etc/init.d/shellback");

    double ent[4] = { 0.0, 4.0, 7.9, 8.0 };
    analysis_result_t r;
    memset(&r, 0, sizeof(r));
    snprintf(r.filename, sizeof(r.filename), "fw.bin");
    r.file_size = 1000; r.overall_entropy = 5.5;
    r.secrets = sec; r.num_secrets = 3;
    r.components = comps; r.num_components = 3;
    r.cves = cves; r.num_cves = ncve;
    r.elfs = elfs; r.num_elfs = 1;
    r.entropy_values = ent; r.entropy_count = 4; r.entropy_window = 4096;
    r.engine_version = "9.9.9"; r.dataset_version = "test-ds"; r.dataset_records = 5;

    char txt[] = "/tmp/automata_rtxt_XXXXXX", js[] = "/tmp/automata_rjson_XXXXXX";
    int fd1 = mkstemp(txt), fd2 = mkstemp(js);
    if (fd1 < 0 || fd2 < 0) return 1;
    close(fd1); close(fd2);
    report_human(&r, txt);
    report_json(&r, js);

    static char t[32768], j[65536];
    FILE *f = fopen(txt, "r"); size_t tn = f ? fread(t, 1, sizeof(t) - 1, f) : 0; if (f) fclose(f); t[tn] = '\0';
    f = fopen(js, "r"); size_t jn = f ? fread(j, 1, sizeof(j) - 1, f) : 0; if (f) fclose(f); j[jn] = '\0';
    unlink(txt); unlink(js);

    int open_b = 0, close_b = 0;
    for (size_t i = 0; i < jn; i++) { if (j[i] == '{') open_b++; if (j[i] == '}') close_b++; }

    int ok_txt = strstr(t, "--- Secrets and credentials (1 unique) ---") != NULL && strstr(t, "2 occurrences") != NULL &&
                 strstr(t, "etc/shadow @0x0, etc/shadow.bak @0x0") != NULL && strstr(t, "Embedded certificates (1)") != NULL &&
                 strstr(t, "--- Components (SBOM) ---") != NULL && strstr(t, "kmod-* x2") != NULL && strstr(t, "kmod-a") == NULL &&
                 strstr(t, "--- CVE Correlation Candidates (0) ---") != NULL && strstr(t, "test-ds (5 unique advisories)") != NULL && strstr(t, "Entropy (each mark covers about 4096 bytes") != NULL &&
                 strstr(t, "referenced by: etc/init.d/shellback") != NULL && strstr(t, "package: shellback 0.1") != NULL &&
                 strstr(t, "SUPERSECRETCONTEXT") == NULL;
    int ok_json = strstr(j, "\"schema_version\": \"1.2\"") != NULL && strstr(j, "\"version\": \"9.9.9\"") != NULL &&
                  strstr(j, "\"id\": \"CRED-0001\"") != NULL && strstr(j, "\"occurrences\": 2") != NULL &&
                  strstr(j, "\"id\": \"CERT-0001\"") != NULL && strstr(j, "\"id\": \"BIN-0001\"") != NULL &&
                  strstr(j, "\"type\": \"suspected_bind_shell\"") != NULL && strstr(j, "\"id\": \"VULN-0001\"") == NULL &&
                  strstr(j, "NVD CPE applicability records") != NULL && strstr(j, "\"limitations\"") != NULL &&
                  strstr(j, "\"verification_status\": \"unverified\"") != NULL && strstr(j, "SUPERSECRETCONTEXT") == NULL &&
                  strstr(j, "\"unique\": 1, \"occurrences\": 2") != NULL && open_b == close_b && j[jn - 2] == '}';
    if (!ok_txt || !ok_json) {
        printf("FAIL: test_report_sections_and_json (txt=%d json=%d)\n", ok_txt, ok_json);
        if (!ok_txt) printf("%s\n", t);
        if (!ok_json) printf("JSON: %s\n", j);
        return 1;
    }
    printf("PASS: test_report_sections_and_json\n");
    return 0;
}

int run_all_tests(void) {
    tests_run = 0;
    tests_passed = 0;
    printf("=== automata engine tests ===\n\n");

    RUN_TEST(test_entropy_zeros);
    RUN_TEST(test_entropy_uniform);
    RUN_TEST(test_entropy_histogram);
    RUN_TEST(test_string_extract);
    RUN_TEST(test_identify_scan);
    RUN_TEST(test_identify_rejects_noise);
    RUN_TEST(test_identify_jffs2_crc);
    RUN_TEST(test_squashfs_validation);
    RUN_TEST(test_elf_validation);
    RUN_TEST(test_extract_gzip_roundtrip);
    RUN_TEST(test_tree_scan);
    RUN_TEST(test_report_escaping);
    RUN_TEST(test_secrets_scan);
    RUN_TEST(test_hash_fnv1a);
    RUN_TEST(test_bounds_readers);
    RUN_TEST(test_sha256);
    RUN_TEST(test_sbom_scan);
    RUN_TEST(test_secrets_false_positives);
    RUN_TEST(test_elf_kinds);
    RUN_TEST(test_sbom_opkg);
    RUN_TEST(test_cve_database);
    RUN_TEST(test_counts_are_clamped);
    RUN_TEST(test_mkdirp);
    RUN_TEST(test_report_findings_layout);
    RUN_TEST(test_fwhdr_netgear_known_answer);
    RUN_TEST(test_fwhdr_chk_trx);
    RUN_TEST(test_fwhdr_uimage);
    RUN_TEST(test_binary_review);
    RUN_TEST(test_secrets_netgear_regressions);
    RUN_TEST(test_secrets_classification);
    RUN_TEST(test_jffs2_extract);
    RUN_TEST(test_jffs2_hostile);
    RUN_TEST(test_cramfs);
    RUN_TEST(test_ubi_header);
    RUN_TEST(test_codecs);
    RUN_TEST(test_tree_limits);
    RUN_TEST(test_tree_deterministic);
    RUN_TEST(test_binary_correlation);
    RUN_TEST(test_extraction_notes);
    RUN_TEST(test_report_sections_and_json);

    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
