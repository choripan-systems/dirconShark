/*
    dirconShark - An app for dissecting DIRCON messages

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

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "uuid.h"
#include "fmtbuf.h"

// 16-bit UUID of some relevant BLE Services
const uint16_t genericAccessService = 0x1800;
const uint16_t genericAttributeService = 0x1801;
const uint16_t deviceInfoService = 0x180A;
const uint16_t heartRateService = 0x180D;
const uint16_t batteryService = 0x180F;
const uint16_t runningSpeedAndCadenceService = 0x1814;
const uint16_t cyclingSpeedAndCadenceService = 0x1816;
const uint16_t cyclingPowerService = 0x1818;
const uint16_t userDataService = 0x181c;
const uint16_t fitnessMachineService = 0x1826;

// 16-bit UUID of some relevant BLE Characteristics
const uint16_t deviceName = 0x2A00;
const uint16_t deviceAppearance = 0x2A01;
const uint16_t batteryLevel = 0x2A19;
const uint16_t modelNumber = 0x2A24;
const uint16_t serialNumber = 0x2A25;
const uint16_t firmwareRevision = 0x2A26;
const uint16_t hardwareRevision = 0x2A27;
const uint16_t softwareRevision = 0x2A28;
const uint16_t manufacturerName = 0x2A29;
const uint16_t heartRateMeasurement = 0x2A37;
const uint16_t bodySensorLocation = 0x2A38;
const uint16_t rscMeasurement = 0x2A53;
const uint16_t rscFeature = 0x2A54;
const uint16_t scControlPoint = 0x2A55;
const uint16_t cscMeasurement = 0x2A5B;
const uint16_t cscFeature = 0x2A5C;
const uint16_t sensorLocation = 0x2A5D;
const uint16_t cyclingPowerMeasurement = 0x2A63;
const uint16_t cyclingPowerFeature = 0x2A65;
const uint16_t cyclingPowerControlPoint = 0x2A66;
const uint16_t weight = 0x2A98;
const uint16_t fitnessMachineFeature = 0x2ACC;
const uint16_t indoorBikeData = 0x2AD2;
const uint16_t trainingStatus = 0x2AD3;
const uint16_t supportedResistanceLevelRange = 0x2AD6;
const uint16_t supportedPowerRange = 0x2AD8;
const uint16_t fitnessMachineControlPoint = 0x2AD9;
const uint16_t fitnessMachineStatus = 0x2ADA;
const uint16_t wahooCpsExt = 0xE005;
const uint16_t wahooGears = 0xE03A;
const uint16_t wahooButtonStatus = 0xE03C;
const uint16_t secureDeviceFirmwareUpdate = 0xFE59;

// 16-bit UUID of some relevant BLE Characteristic Descriptors
const uint16_t clientCharacteristicConfiguration = 0x2902;

// BLE Base 128-bit UUID: 00 00 nn nn 00 00 10 00  80 00 00 80 5f 9b 34 fb
Uuid128 bleBaseUUID = {
        .data = { 0x00, 0x00, 0x00, 0x00,
                  0x00, 0x00,
                  0x10, 0x00,
                  0x80, 0x00,
                  0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb }
};

// Nordic Semiconductor Base 128-bit UUID: 6e400000-b5a3-f393-e0a9-e50e24dcca9e
Uuid128 nordicSemiBaseUUID = {
        .data = { 0x6e, 0x40, 0x00, 0x00,
                  0xb5, 0xa3,
                  0xf3, 0x93,
                  0xe0, 0xa9,
                  0xe5, 0x0e, 0x24, 0xdc, 0xca, 0x9e }
};

// Wahoo Fitness Base 128-bit UUID: a0 26 00 00 0a 7d 4a b3 97 fa f1 50 0f 9f eb 8b
Uuid128 wahooFitnessBaseUUID = {
        .data = { 0xa0, 0x26, 0x00, 0x00,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: E002 Characteristic
Uuid128 wahooFitnessE002Characteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x02,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: E004 Characteristic
Uuid128 wahooFitnessE004Characteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x04,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: Cycling Power Service Extension
Uuid128 wahooFitnessE005Characteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x05,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: E00A Characteristic
Uuid128 wahooFitnessE00ACharacteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x0A,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: Fitness Equipment Workout Program Name Characteristic
Uuid128 wahooFitnessEquipmentWorkoutProgramNameCharacteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x1b,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: Fitness Equipment Measurement Characteristic
Uuid128 wahooFitnessEquipmentMeasurementCharacteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x1d,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: Fitness Equipment State Characteristic
Uuid128 wahooFitnessEquipmentStateCharacteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x1e,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: Fitness Equipment Type Characteristic
Uuid128 wahooFitnessEquipmentTypeCharacteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x1f,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: Fitness Equipment State Name Characteristic
Uuid128 wahooFitnessEquipmentStateNameCharacteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x20,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: E023 Characteristic
Uuid128 wahooFitnessE023Characteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x23,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: E037 Characteristic
Uuid128 wahooFitnessE037Characteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x37,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: E039 Characteristic
Uuid128 wahooFitnessE039Characteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x39,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: Wahoo Bike Gear Status
Uuid128 wahooGearStatusCharacteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x3a,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: E03B Characteristic
Uuid128 wahooFitnessE03BCharacteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x3b,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: Wahoo Bike Button Status
Uuid128 wahooButtonStatusCharacteristic = {
        .data = { 0xa0, 0x26, 0xe0, 0x3c,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: GEM Module Firmware update Service
Uuid128 wahooGemModuleFirmwareUpdateService = {
        .data = { 0xa0, 0x26, 0xee, 0x01,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: Custom EE03 Service
Uuid128 wahooFitnessEE03Service = {
        .data = { 0xa0, 0x26, 0xee, 0x03,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: Custom EE06 Service
Uuid128 wahooFitnessEE06Service = {
        .data = { 0xa0, 0x26, 0xee, 0x06,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: Wahoo Fitness Equipment Service
Uuid128 wahooFitnessEquipmentService = {
        .data = { 0xa0, 0x26, 0xee, 0x07,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: Wahoo Fitness Machine Service
Uuid128 wahooFitnessMachineService = {
        .data = { 0xa0, 0x26, 0xee, 0x0b,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

// Wahoo Fitness: Wahoo Fitness Bike Service
Uuid128 wahooFitnessBikeService = {
        .data = { 0xa0, 0x26, 0xee, 0x0d,
                  0x0a, 0x7d,
                  0x4a, 0xb3,
                  0x97, 0xfa,
                  0xf1, 0x50, 0x0f, 0x9f, 0xeb, 0x8b }
};

bool isWahooFitnessUUID(const Uuid128 *uuid)
{
    return baseUuid128Eq(uuid, &wahooFitnessBaseUUID);
}

// ZWIFT HUB Base 128-bit UUID
Uuid128 zwiftHubBaseUUID = {
        .data = { 0xc4, 0x63, 0x00, 0x00,
                  0x00, 0x3f,
                  0x4c, 0xec,
                  0x89, 0x94,
                  0xe4, 0x89,
                  0xb0, 0x4d, 0x85, 0x7f }
 };

// ZWIFT PROTO Base 128-bit UUID
Uuid128 zwiftProtoBaseUUID = {
        .data = { 0x00, 0x00, 0x00, 0x00,
                  0x19, 0xca,
                  0x46, 0x51,
                  0x86, 0xe5,
                  0xfa, 0x29, 0xdc, 0xdd, 0x09, 0xd1 }
};

// Zwift PROTO Service: 00000001-19CA-4651-86E5-FA29DCDD09D1
Uuid128 zwiftProtoService = {
        .data = { 0x00, 0x00, 0x00, 0x01,
                  0x19, 0xca,
                  0x46, 0x51,
                  0x86, 0xe5,
                  0xfa, 0x29, 0xdc, 0xdd, 0x09, 0xd1 }
};

// Zwift PROTO Sensor Data Characteristic: 00000002-19CA-4651-86E5-FA29DCDD09D1
Uuid128 zwiftProtoSensorData = {
        .data = { 0x00, 0x00, 0x00, 0x02,
                  0x19, 0xca,
                  0x46, 0x51,
                  0x86, 0xe5,
                  0xfa, 0x29, 0xdc, 0xdd, 0x09, 0xd1 }
};

// Zwift PROTO Command Request Characteristic: 00000003-19CA-4651-86E5-FA29DCDD09D1
Uuid128 zwiftProtoCommandRequest = {
        .data = { 0x00, 0x00, 0x00, 0x03,
                  0x19, 0xca,
                  0x46, 0x51,
                  0x86, 0xe5,
                  0xfa, 0x29, 0xdc, 0xdd, 0x09, 0xd1 }
};

// Zwift PROTO Command Response Characteristic: 00000004-19CA-4651-86E5-FA29DCDD09D1
Uuid128 zwiftProtoCommandResponse = {
        .data = { 0x00, 0x00, 0x00, 0x04,
                  0x19, 0xca,
                  0x46, 0x51,
                  0x86, 0xe5,
                  0xfa, 0x29, 0xdc, 0xdd, 0x09, 0xd1 }
};

bool isZwiftUUID(const Uuid128 *uuid)
{
    return (baseUuid128Eq(uuid, &zwiftHubBaseUUID) || baseUuid128Eq(uuid, &zwiftProtoBaseUUID));
}

// Elite Base 128-bit UUID 347B0000-7635-408B-8918-8FF3949CE592
Uuid128 eliteBaseUUID = {
        .data = { 0x34, 0x7B, 0x00, 0x00,
                  0x76, 0x35,
                  0x40, 0x8B,
                  0x89, 0x18,
                  0x8F, 0xF3, 0x94, 0x9C, 0xE5, 0x92 }
};

bool isEliteUUID(const Uuid128 *uuid)
{
    return baseUuid128Eq(uuid, &eliteBaseUUID);
}

// CycleOps Service C0F4013A-A837-4165-BAB9-654EF70747C6
Uuid128 cycleOpsService = {
        .data = { 0xC0, 0xF4, 0x01, 0x3A,
                  0xA8, 0x37,
                  0x41, 0x65,
                  0xBA, 0xB9,
                  0x65, 0x4E, 0xF7, 0x07, 0x47, 0xC6 }
};

// CycleOps System Weight Characteristic 0D18A170-5498-11E9-8647-D663BD873D93
Uuid128 cycleOpsSystemWeight = {
        .data = { 0x0D, 0x18, 0xA1, 0x70,
                  0x54, 0x98,
                  0x11, 0xE9,
                  0x86, 0x47,
                  0xD6, 0x63, 0xBD, 0x87, 0x3D, 0x93 }
 };

bool isCycleOpsUUID(const Uuid128 *uuid)
{
    return (baseUuid128Eq(uuid, &cycleOpsService) || baseUuid128Eq(uuid, &cycleOpsSystemWeight));
}


// Choripan Systems Base 128-bit UUID: D8480000-D531-4635-83C4-DE0BD36DF2D9
//
// NOTE: The first 4 bytes in the UUID use the following format: D848XXYY
// where the byte XX identifies the BLE service, and the byte YY identifies
// the characteristic within the XX service.
Uuid128 choriSysBaseUUID = {
        .data = { 0xD8, 0x48, 0x00, 0x00,
                  0xD5, 0x31,
                  0x46, 0x35,
                  0x83, 0xC4,
                  0xDE, 0x0B, 0xD3, 0x6D, 0xF2, 0xD9 }
};

Uuid128 noBleDeviceService = {
        .data = { 0xD8, 0x48, 0x01, 0x00,
                  0xD5, 0x31,
                  0x46, 0x35,
                  0x83, 0xC4,
                  0xDE, 0x0B, 0xD3, 0x6D, 0xF2, 0xD9 }
};

Uuid128 noBleCyclingPowerServiceDevice = {
        .data = { 0xD8, 0x48, 0x01, 0x01,
                  0xD5, 0x31,
                  0x46, 0x35,
                  0x83, 0xC4,
                  0xDE, 0x0B, 0xD3, 0x6D, 0xF2, 0xD9 }
};

Uuid128 noBleFitnessMachineServiceDevice = {
        .data = { 0xD8, 0x48, 0x01, 0x02,
                  0xD5, 0x31,
                  0x46, 0x35,
                  0x83, 0xC4,
                  0xDE, 0x0B, 0xD3, 0x6D, 0xF2, 0xD9 }
};

Uuid128 noBleHeartRateServiceDevice = {
        .data = { 0xD8, 0x48, 0x01, 0x03,
                  0xD5, 0x31,
                  0x46, 0x35,
                  0x83, 0xC4,
                  0xDE, 0x0B, 0xD3, 0x6D, 0xF2, 0xD9 }
};

Uuid128 noBleDeviceCommandRequest = {
        .data = { 0xD8, 0x48, 0x01, 0x04,
                  0xD5, 0x31,
                  0x46, 0x35,
                  0x83, 0xC4,
                  0xDE, 0x0B, 0xD3, 0x6D, 0xF2, 0xD9 }
};

Uuid128 noBleDeviceCommandStatus = {
        .data = { 0xD8, 0x48, 0x01, 0x05,
                  0xD5, 0x31,
                  0x46, 0x35,
                  0x83, 0xC4,
                  0xDE, 0x0B, 0xD3, 0x6D, 0xF2, 0xD9 }
};

Uuid128 noBleDeviceGearStatus = {
        .data = { 0xD8, 0x48, 0x01, 0x06,
                  0xD5, 0x31,
                  0x46, 0x35,
                  0x83, 0xC4,
                  0xDE, 0x0B, 0xD3, 0x6D, 0xF2, 0xD9 }
};

typedef struct UuidRec {
    const uint16_t uuid;
    const char *name;
} UuidRec;

static UuidRec uuidNameTbl[] = {
        // Service UUID's
        { genericAccessService, "Generic Access Service" },
        { genericAttributeService, "Generic Attribute Service" },
        { deviceInfoService, "Device Information Service" },
        { heartRateService, "Heart Rate Service" },
        { batteryService, "Battery Service" },
        { runningSpeedAndCadenceService, "Running Speed & Cadence Service" },
        { cyclingSpeedAndCadenceService, "Cycling Speed & Cadence Service" },
        { cyclingPowerService, "Cycling Power Service" },
        { userDataService, "User Data Service" },
        { fitnessMachineService, "Fitness Machine Service" },

        // Characteristic UUID's
        { deviceName, "Device Name" },
        { deviceAppearance, "Device Appearance" },
        { batteryLevel, "Battery Level" },
        { modelNumber, "Model Number" },
        { serialNumber, "Serial Number" },
        { firmwareRevision, "Firmware Revision" },
        { hardwareRevision, "Hardware Revision" },
        { softwareRevision, "Software Revision" },
        { manufacturerName, "Manufacturer Name" },
        { heartRateMeasurement, "Heart Rate Measurement" },
        { bodySensorLocation, "Body Sensor Location" },
        { rscMeasurement, "Running Speed & Cadence Measurement" },
        { rscFeature, "Running Speed & Cadence Feature" },
        { scControlPoint, "Speed & Cadence Control Point" },
        { cscMeasurement, "Cycling Speed & Cadence Measurement" },
        { cscFeature, "Cycling Speed & Cadence Feature" },
        { sensorLocation, "Sensor Location" },
        { cyclingPowerMeasurement, "Cycling Power Measurement" },
        { cyclingPowerFeature, "Cycling Power Feature" },
        { cyclingPowerControlPoint, "Cycling Power Control Point" },
        { weight, "Weight" },
        { fitnessMachineFeature, "Fitness Machine Feature" },
        { indoorBikeData, "Indoor Bike Data" },
        { trainingStatus, "Training Status" },
        { supportedResistanceLevelRange, "Supported Resistance Level Range" },
        { supportedPowerRange, "Supported Power Range" },
        { fitnessMachineControlPoint, "Fitness Machine Control Point" },
        { fitnessMachineStatus, "Fitness Machine Status" },
        { wahooGears, "Wahoo Bike Gears" },
        { wahooButtonStatus, "Wahoo Bike Button Status" },
        { secureDeviceFirmwareUpdate, "Secure Device Firmware Update" },

        { 0, NULL }
};

const char *fmtUuidName(uint16_t uuid)
{
    for (int i = 0; uuidNameTbl[i].uuid != 0; i++) {
        if (uuid == uuidNameTbl[i].uuid)
            return uuidNameTbl[i].name;
    }

    return "???";
}

void uint16ToUuid128(Uuid128 *uuid, uint16_t uint16)
{
    memcpy(uuid, &bleBaseUUID, sizeof (Uuid128));
    uuid->data[2] = (uint16 >> 8);
    uuid->data[3] = (uint16 & 0xff);
}

int scanUuid16(const char *val, uint16_t *uuid)
{
    uint32_t hi, lo;

    if (strlen(val) == 4) {
        if (sscanf(val,
                "%02x%02x",
                &hi, &lo) == 2) {
            *uuid = (hi << 8) | lo;
            return 0;
        }
    }

    return -1;
}

uint16_t uuid128ToUint16(const Uuid128 *uuid)
{
    return ((uuid->data[2] << 8) | (uuid->data[3]));
}

bool uuid128Eq(const Uuid128 *uuid1, const Uuid128 *uuid2)
{
    return (memcmp(uuid1, uuid2, sizeof (Uuid128)) == 0) ? true : false;
}

bool baseUuid128Eq(const Uuid128 *uuid1, const Uuid128 *uuid2)
{
    for (int i = 0; i < 16; i++) {
        // Ignore bytes #2 and #3
        if ((i == 2) || (i == 3))
            continue;
        if (uuid1->data[i] != uuid2->data[i])
            return false;
    }

    return true;
}

const char *fmtUuid128Name(const Uuid128 *uuid)
{
    static char strBuf[64];
    FmtBuf fmtBuf;

    fmtBufInit(&fmtBuf, strBuf, sizeof (strBuf));

    if (baseUuid128Eq(uuid, &bleBaseUUID)) {
        return fmtUuidName(uuid128ToUint16(uuid));
    } else if (baseUuid128Eq(uuid, &eliteBaseUUID)) {
        uint8_t id = uuid->data[3];
        fmtBufAppend(&fmtBuf, "Elite ");
        if (id == 0x01) {
            fmtBufAppend(&fmtBuf, "Service");
        } else if (id == 0x18) {
            fmtBufAppend(&fmtBuf, "Weight Characteristic");
        } else {
            fmtBufAppend(&fmtBuf, "%02X Characteristic", id);
        }
        return fmtBuf.buf;
    } else if (baseUuid128Eq(uuid, &nordicSemiBaseUUID)) {
        // https://docs.nordicsemi.com/bundle/ncs-latest/page/nrf/libraries/bluetooth_services/services/nus.html
        // http://file.elecfans.com/web1/M00/20/D2/oYYBAFmk2JOADMegAAu4fGDEUUo022.pdf
        uint8_t id = uuid->data[3];
        fmtBufAppend(&fmtBuf, "Nordic Semiconductor ");
        if (id == 0x01) {
            fmtBufAppend(&fmtBuf, "UART Service");
        } else if (id == 0x02) {
            fmtBufAppend(&fmtBuf, "RX Characteristic");
        } else if (id == 0x03) {
            fmtBufAppend(&fmtBuf, "TX Characteristic");
        } else if (id == 0x04) {
            fmtBufAppend(&fmtBuf, "Baud Rate Characteristic");
        }
        return fmtBuf.buf;
    } else if (baseUuid128Eq(uuid, &wahooFitnessBaseUUID)) {
        // Wahoo Fitness UUID: byte #2 indicates whether it is a
        // characteristic (0xE0) or a service (0xEE)
        fmtBufAppend(&fmtBuf, "Wahoo Fitness ");
        if (uuid->data[2] == 0xE0) {
            uint8_t chrId = uuid->data[3];
            if (chrId == wahooGearStatusCharacteristic.data[3]) {
                fmtBufAppend(&fmtBuf, "%s", "Gears");
            } else if (chrId == wahooButtonStatusCharacteristic.data[3]) {
                fmtBufAppend(&fmtBuf, "%s", "Button Status");
            } else {
                fmtBufAppend(&fmtBuf, "%02X%02X", uuid->data[2], chrId);
            }
            fmtBufAppend(&fmtBuf, " Characteristic");
            return fmtBuf.buf;
        } else if (uuid->data[2] == 0xEE) {
            uint8_t svcId = uuid->data[3];
            if (svcId == wahooGemModuleFirmwareUpdateService.data[3]) {
                fmtBufAppend(&fmtBuf, "GEM Module Firmware Update");
            } else if (svcId == wahooFitnessEquipmentService.data[3]) {
                fmtBufAppend(&fmtBuf, "Equipment");
            } else if (svcId == wahooFitnessMachineService.data[3]) {
                fmtBufAppend(&fmtBuf, "Machine");
            } else if (svcId == wahooFitnessBikeService.data[3]) {
                fmtBufAppend(&fmtBuf, "Bike");
            } else {
                fmtBufAppend(&fmtBuf, "%02X%02X", uuid->data[2], svcId);
            }
            fmtBufAppend(&fmtBuf, " Service");
            return fmtBuf.buf;
        }
    } else if (baseUuid128Eq(uuid, &zwiftHubBaseUUID)) {
        uint16_t uuid16 = uuid128ToUint16(uuid);
        if (uuid16 == 0x0001) {
            fmtBufAppend(&fmtBuf, "ZWIFT Hub Service");
        } else if (uuid->data[2] == 0x2b) {
            fmtBufAppend(&fmtBuf, "%02X Characteristic", uuid->data[3]);
        }
        return fmtBuf.buf;
    } else if (baseUuid128Eq(uuid, &zwiftProtoBaseUUID)) {
        uint16_t uuid16 = uuid128ToUint16(uuid);
        if (uuid16 == 0x0001) {
            fmtBufAppend(&fmtBuf, "ZWIFT Proto Service");
        } else if (uuid16 == 0x0002) {
            fmtBufAppend(&fmtBuf, "Sensor Data");
        } else if (uuid16 == 0x0003) {
            fmtBufAppend(&fmtBuf, "Command Request");
        } else if (uuid16 == 0x0004) {
            fmtBufAppend(&fmtBuf, "Command Response");
        } else {
            fmtBufAppend(&fmtBuf, "%04X Characteristic", uuid16);
        }
        return fmtBuf.buf;
    } else if (uuid128Eq(uuid, &cycleOpsService)) {
        return "CycleOps Service";
    } else if (uuid128Eq(uuid, &cycleOpsSystemWeight)) {
        return "CycleOps System Weight";
    }

    return "???";
}

// Format a 128-bit UUID
const char *fmtUuid128(const Uuid128 *uuid)
{
    static char fmtBuf[38];
    snprintf(fmtBuf, sizeof (fmtBuf), "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
            uuid->data[0], uuid->data[1], uuid->data[2], uuid->data[3],
            uuid->data[4], uuid->data[5],
            uuid->data[6], uuid->data[7],
            uuid->data[8], uuid->data[9],
            uuid->data[10], uuid->data[11], uuid->data[12], uuid->data[13], uuid->data[14], uuid->data[15]);
    return fmtBuf;
}

int scanUuid128(const char *str, Uuid128 *uuid)
{
    uint32_t data[16];

    if (strlen(str) == 36) {
        if (sscanf(str,
                "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                &data[0], &data[1], &data[2], &data[3],
                &data[4], &data[5],
                &data[6], &data[7],
                &data[8], &data[9],
                &data[10], &data[11], &data[12], &data[13], &data[14], &data[15]) == 16) {
            for (int i = 0; i < 16; i++)
                uuid->data[i] = data[i];
            return 0;
        }

        if (sscanf(str,
                "%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
                &data[0], &data[1], &data[2], &data[3],
                &data[4], &data[5],
                &data[6], &data[7],
                &data[8], &data[9],
                &data[10], &data[11], &data[12], &data[13], &data[14], &data[15]) == 16) {
            for (int i = 0; i < 16; i++)
                uuid->data[i] = data[i];
            return 0;
        }
    }

    return -1;
}
