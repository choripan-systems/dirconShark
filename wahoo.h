/*
    dirconServer - An app that simulates an FTMS-compatible bike trainer

    Copyright (C) 2023  Marcelo Mourier  marcelo_mourier@yahoo.com

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#pragma once

#include <stdint.h>

#include "defs.h"

// Wahoo Cycling Power Service Extension Characteristic: a026e005-0a7d-4ab3-97fa-f1500f9feb8b
//
// Before the BLE SIG released the Fitness Machine Service (FTMS)
// specification, this characteristic was used to set various
// configuration values on the indoor trainer.
//
struct CpsExt {
    uint8_t opCode;     // see below
    uint8_t data[0];    // 0-N bytes
} __attribute__((packed));
typedef struct CpsExt CpsExt;

#define REQ_CONTROL                 0x20    // { ???(UINT16) }
#define SET_LOAD_INTENSITY          0x40
#define SET_LOAD_LEVEL              0x41
#define SET_LOAD_ERG                0x42
#define SET_RIDER_DATA              0x43    // { weight(UINT16), crr(UINT16), cwr(UINT16) }
#define SET_GRADIENT                0x46    // { gradient(INT16) }
#define SET_WIND_SPEED              0x47
#define SET_WHEEL_CIRCUMFERENCE     0x48

// Wahoo Bike Characteristics

// Handlebar Button Status Characteristic: a026e03c-0a7d-4ab3-97fa-f1500f9feb8b
struct ButtonStatus {
    uint8_t flags[2];   // see BSF_XXX flags below
    uint8_t data;       // ???
} __attribute__((packed));
typedef struct ButtonStatus ButtonStatus;

#define BSF_LEFT_BRAKE          bitMask(0)
#define BSF_LEFT_FORWARD        bitMask(1)
#define BSF_LEFT_BACK           bitMask(2)
#define BSF_LEFT_SHIFT1         bitMask(3)
#define BSF_LEFT_SHIFT2         bitMask(4)
#define BSF_LEFT_INNER          bitMask(5)
#define BSF_RIGHT_BRAKE         bitMask(6)
#define BSF_RIGHT_FORWARD       bitMask(7)
#define BSF_RIGHT_BACK          bitMask(8)
#define BSF_RIGHT_SHIFT1        bitMask(9)
#define BSF_RIGHT_SHIFT2        bitMask(10)
#define BSF_RIGHT_INNER         bitMask(11)
#define BSF_RFU1                bitMask(12)
#define BSF_RFU2                bitMask(13)
#define BSF_RFU3                bitMask(14)
#define BSF_RFU4                bitMask(15)




