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

#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "defs.h"

// 128-bit UUID
typedef struct Uuid128 {
    uint8_t data[16];
} Uuid128;

// 16-bit UUID of some relevant BLE Services
extern const uint16_t genericAccessService;
extern const uint16_t genericAttributeService;
extern const uint16_t deviceInfoService;
extern const uint16_t heartRateService;
extern const uint16_t batteryService;
extern const uint16_t runningSpeedAndCadenceService;
extern const uint16_t cyclingSpeedAndCadenceService;
extern const uint16_t cyclingPowerService;
extern const uint16_t userDataService;
extern const uint16_t fitnessMachineService;

// 16-bit UUID of some relevant BLE Characteristics
extern const uint16_t deviceName;
extern const uint16_t deviceAppearance;
extern const uint16_t batteryLevel;
extern const uint16_t modelNumber;
extern const uint16_t serialNumber;
extern const uint16_t firmwareRevision;
extern const uint16_t hardwareRevision;
extern const uint16_t softwareRevision;
extern const uint16_t manufacturerName;
extern const uint16_t heartRateMeasurement;
extern const uint16_t bodySensorLocation;
extern const uint16_t rscMeasurement;
extern const uint16_t scControlPoint;
extern const uint16_t rscFeature;
extern const uint16_t cscMeasurement;
extern const uint16_t cscFeature;
extern const uint16_t sensorLocation;
extern const uint16_t cyclingPowerMeasurement;
extern const uint16_t cyclingPowerFeature;
extern const uint16_t cyclingPowerControlPoint;
extern const uint16_t weight;
extern const uint16_t fitnessMachineFeature;
extern const uint16_t indoorBikeData;
extern const uint16_t trainingStatus;
extern const uint16_t supportedResistanceLevelRange;
extern const uint16_t supportedPowerRange;
extern const uint16_t fitnessMachineControlPoint;
extern const uint16_t fitnessMachineStatus;
extern const uint16_t wahooCpsExt;
extern const uint16_t wahooGears;
extern const uint16_t wahooButtonStatus;
extern const uint16_t secureDeviceFirmwareUpdate;

// 16-bit UUID of some relevant BLE Characteristic Descriptors
extern const uint16_t clientCharacteristicConfiguration;

// BLE Base 128-bit UUID
extern Uuid128 bleBaseUUID;

// Nordic Semi custom UUID's

// Nordic Semiconductor Base 128-bit UUID: 6e400000-b5a3-f393-e0a9-e50e24dcca9e
extern Uuid128 nordicSemiBaseUUID;

// Wahoo Fitness custom UUID's

// Wahoo Fitness Base 128-bit UUID: a0260000-0a7d-4ab3-97fa-f1500f9feb8b
extern Uuid128 wahooFitnessBaseUUID;

extern Uuid128 wahooFitnessE002Characteristic;
extern Uuid128 wahooFitnessE004Characteristic;
extern Uuid128 wahooFitnessE005Characteristic;
extern Uuid128 wahooFitnessE00ACharacteristic;
extern Uuid128 wahooFitnessEquipmentWorkoutProgramNameCharacteristic;
extern Uuid128 wahooFitnessEquipmentMeasurementCharacteristic;
extern Uuid128 wahooFitnessEquipmentStateCharacteristic;
extern Uuid128 wahooFitnessEquipmentTypeCharacteristic;
extern Uuid128 wahooFitnessEquipmentStateNameCharacteristic;
extern Uuid128 wahooFitnessE023Characteristic;
extern Uuid128 wahooFitnessE037Characteristic;
extern Uuid128 wahooFitnessE039Characteristic;
extern Uuid128 wahooGearStatusCharacteristic;
extern Uuid128 wahooFitnessE03BCharacteristic;
extern Uuid128 wahooButtonStatusCharacteristic;

extern Uuid128 wahooGemModuleFirmwareUpdateService;
extern Uuid128 wahooFitnessEE03Service;
extern Uuid128 wahooFitnessEE06Service;
extern Uuid128 wahooFitnessEquipmentService;
extern Uuid128 wahooFitnessMachineService;
extern Uuid128 wahooFitnessBikeService;

// ZWIFT HUB Base 128-bit UUID
extern Uuid128 zwiftHubBaseUUID;

// ZWIFT PROTO Base 128-bit UUID
extern Uuid128 zwiftProtoBaseUUID;

// Zwift PROTO Service: 00000001-19CA-4651-86E5-FA29DCDD09D1
extern Uuid128 zwiftProtoService;

// Zwift PROTO Sensor Data Characteristic: 00000002-19CA-4651-86E5-FA29DCDD09D1
extern Uuid128 zwiftProtoSensorData;

// Zwift PROTO Command Request Characteristic: 00000003-19CA-4651-86E5-FA29DCDD09D1
extern Uuid128 zwiftProtoCommandRequest;

// Zwift PROTO Command Response Characteristic: 00000004-19CA-4651-86E5-FA29DCDD09D1
extern Uuid128 zwiftProtoCommandResponse;

// Elite Base 128-bit UUID
extern Uuid128 eliteBaseUUID;

// CycleOps Service C0F4013A-A837-4165-BAB9-654EF70747C6
extern Uuid128 cycleOpsService;

// CycleOps System Weight Characteristic 0D18A170-5498-11E9-8647-D663BD873D93
extern Uuid128 cycleOpsSystemWeight;

// Choripan Systems Base 128-bit UUID: D8480000-D531-4635-83C4-DE0BD36DF2D9
//
// NOTE: The first 4 bytes in the UUID use the following format: D848XXYY
// where the byte XX identifies the BLE service, and the byte YY identifies
// the characteristic within the XX service.
extern Uuid128 choriSysBaseUUID;

extern Uuid128 noBleDeviceService;

extern Uuid128 noBleCyclingPowerServiceDevice;
extern Uuid128 noBleFitnessMachineServiceDevice;
extern Uuid128 noBleHeartRateServiceDevice;
extern Uuid128 noBleDeviceCommandRequest;
extern Uuid128 noBleDeviceCommandStatus;
extern Uuid128 noBleDeviceGearStatus;

typedef enum SvcId {
    invSvc = 0x00,
    noBleDeviceSvc = 0x01,
} SvcId;

typedef enum ChrId {
    invChr = 0x00,
    cpsDevChr = 0x01,
    ftmsDevChr = 0x02,
    hrmDevChr = 0x03,
    cmdReqChr = 0x04,
    cmdStatusChr = 0x05,
    gearStatusChr = 0x06,
} ChrId;

__BEGIN_DECLS

extern const char *fmtUuidName(uint16_t uint16);

extern void uint16ToUuid128(Uuid128 *uuid, uint16_t uint16);
extern uint16_t uuid128ToUint16(const Uuid128 *uuid);
extern int scanUuid16(const char *val, uint16_t *uuid);

extern bool uuid128Eq(const Uuid128 *uuid1, const Uuid128 *uuid2);
extern bool baseUuid128Eq(const Uuid128 *uuid1, const Uuid128 *uuid2);
extern const char *fmtUuid128(const Uuid128 *uuid);
extern const char *fmtUuid128Name(const Uuid128 *uuid);
extern int scanUuid128(const char *str, Uuid128 *uuid);

__END_DECLS
