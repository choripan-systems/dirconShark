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

#include <ctype.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>

#include "cps.h"
#include "binbuf.h"
#include "dircon.h"
#include "fmtbuf.h"
#include "ftms.h"
#include "uuid.h"
#include "wahoo.h"

int8_t getSINT8(const uint8_t *data)
{
    int8_t value = data[0];
    return (int8_t) value;
}

uint8_t getUINT8(const uint8_t *data)
{
    uint8_t value = data[0];
    return value;
}

int16_t getSINT16(const uint8_t *data)
{
    uint16_t value = ((uint16_t) data[1] << 8) | (uint16_t) data[0];
    return (int16_t) value;
}

uint16_t getUINT16(const uint8_t *data)
{
    uint16_t value = ((uint16_t) data[1] << 8) | (uint16_t) data[0];
    return value;
}

int32_t getSINT24(const uint8_t *data)
{
    uint32_t value = ((uint32_t) data[2] <<16) | ((uint32_t) data[1] << 8) | (uint32_t) data[0];
    return (uint32_t) value;
}

uint32_t getUINT24(const uint8_t *data)
{
    uint32_t value = ((uint32_t) data[2] << 16) | ((uint32_t) data[1] << 8) | (uint32_t) data[0];
    return value;
}

int32_t getSINT32(const uint8_t *data)
{
    uint32_t value = ((uint32_t) data[3] << 24) | ((uint32_t) data[2] <<16) | ((uint32_t) data[1] << 8) | (uint32_t) data[0];
    return (uint32_t) value;
}

uint32_t getUINT32(const uint8_t *data)
{
    uint32_t value = ((uint32_t) data[3] << 24) | ((uint32_t) data[2] << 16) | ((uint32_t) data[1] << 8) | (uint32_t) data[0];
    return value;
}

// Subtract two timeval values: result = x - y
static void tvSub(struct timeval *result, const struct timeval *x, const struct timeval *y)
{
    struct timeval x0 = *x;

    if (x0.tv_usec < y->tv_usec) {
        x0.tv_usec += 1000000L;
        x0.tv_sec -= 1;
    }

    result->tv_sec = x0.tv_sec - y->tv_sec;
    result->tv_usec = x0.tv_usec - y->tv_usec;
}

static const char *fmtDevId(DevId devId)
{
    if (devId == client)
        return "client";
    else if (devId == server)
        return "server";

    return "???";
}

static const char *fmtMesgId(DirconMesgId mesgId)
{
    const char *mesgIdName = "???";
    static const char *mesgIdNameTable[] = {
        [DiscoverServices] = "Discover Services",
        [DiscoverCharacteristics] = "Discover Characteristics",
        [ReadCharacteristic] = "Read Characteristic",
        [WriteCharacteristic] = "Write Characteristic",
        [EnableCharacteristicNotifications] = "Enable Characteristic Notifications",
        [UnsolicitedCharacteristicNotification] = "Unsolicited Characteristic Notification",
    };

    if ((mesgId >= DiscoverServices) && (mesgId <= UnsolicitedCharacteristicNotification)) {
        mesgIdName = mesgIdNameTable[mesgId];
    } else if (mesgId == Error) {
        mesgIdName = "Error";
    }

    return mesgIdName;
}

static const char *fmtRespCode(DirconRespCode respCode)
{
    const char *respCodeName = "???";
    static const char *respCodeNameTable[] = {
        [SuccessRequest] = "Success",
        [UnknownMessageType] = "Unknown Message Type",
        [UnexpectedError] = "Unexpected Error",
        [ServiceNotFound] = "Service Not Found",
        [CharacteristicNotFound] = "Characteristic Not Found",
        [CharacteristicOperationNotSupported] = "Characteristic Operation Not Supported",
        [CharacteristicWriteFailed] = "Characteristic Write Failed",
        [UnknownProtocol] = "Unknown Protocol",
    };

    if ((respCode >= SuccessRequest) && (respCode <= UnknownProtocol)) {
        respCodeName = respCodeNameTable[respCode];
    }

    return respCodeName;
}

static const char *fmtCharProp(uint8_t prop)
{
    static char fmtBuf[64];
    int len = sizeof (fmtBuf);
    int n = 0;
    if (prop & DIRCON_CHAR_PROP_READ)
        n += snprintf((fmtBuf + n), (len - n), "READ,");
    if (prop & DIRCON_CHAR_PROP_WRITE)
        n += snprintf((fmtBuf + n), (len - n), "WRITE,");
    if (prop & DIRCON_CHAR_PROP_NOTIFY)
        n += snprintf((fmtBuf + n), (len - n), "NOTIFY,");
    if (n != 0) {
        fmtBuf[n-1] = '\0';
    }
    return fmtBuf;
}

static const char *fmtIndBikeSimParms(const IndBikeSimParms *ibsp)
{
    static char buf[128];
    FmtBuf fmtBuf;

    fmtBufInit(&fmtBuf, buf, sizeof (buf));

    fmtBufAppend(&fmtBuf, "windSpeed: %.3lf [mps]\n", (getUINT16(ibsp->windSpeed) / 1000.0));
    fmtBufAppend(&fmtBuf, "grade: %.3lf [%%]\n", (getUINT16(ibsp->grade) / 100.0));
    fmtBufAppend(&fmtBuf, "crr: %.5lf\n", (ibsp->crr / 10000.0));
    fmtBufAppend(&fmtBuf, "cw: %.3lf [kg/m]\n", (ibsp->cw / 100.0));

    return fmtBuf.buf;
}

static const char *fmtFmcpOpCode(uint8_t opCode)
{
    const char *name = "???";

    static const char *opCodeNameTbl[] = {
        [FMCP_REQUEST_CONTROL] = "Request Control",
        [FMCP_RESET] = "Reset",
        [FMCP_SET_TGT_SPEED] = "Set Target Speed",
        [FMCP_SET_TGT_INCLINATION] = "Set Target Inclination",
        [FMCP_SET_TGT_RESISTANCE] = "Set Target Resistance",
        [FMCP_SET_TGT_POWER] = "Set Target Power",
        [FMCP_SET_TGT_HEART_RATE] = "Set Target Heart Rate",
        [FMCP_START_OR_RESUME] = "Start or Resume",
        [FMCP_STOP_OR_PAUSE] = "Stop or Pause",
        [FMCP_SET_TGT_EXP_ENERGY] = "Set Target Exp Energy",
        [FMCP_SET_TGT_NUM_STEPS] = "Set Target Number of Steps",
        [FMCP_SET_TGT_NUM_STRIDES] = "Set Target Number of Strides",
        [FMCP_SET_TGT_DISTANCE] = "Set Target Distance",
        [FMCP_SET_TGT_TRAINING_TIME] = "Set Target Training Time",
        [FMCP_SET_TGT_TIME_2_HRZ] = "Set Target Time in Two HR Zone",
        [FMCP_SET_TGT_TIME_3_HRZ] = "Set Target Time in Three HR Zone",
        [FMCP_SET_TGT_TIME_5_HRZ] = "Set Target Time in Five HR Zone",
        [FMCP_SET_INDOOR_BIKE_SIM_PARMS] = "Set Indoor Bike Simulation Parameters",
        [FMCP_SET_WHEEL_CIRCUMFERENCE] = "Set Wheel Circumference",
        [FMCP_SET_SPIN_DOWN_CONTROL] = "Set Spin Down Control",
        [FMCP_SET_TGT_CADENCE] = "Set Target Cadence",
    };

    if ((opCode >= FMCP_REQUEST_CONTROL) && (opCode <= FMCP_SET_TGT_CADENCE))
        name = opCodeNameTbl[opCode];
    else if (opCode == FMCP_RESPONSE_CODE)
        name = "Response Code";

    return name;
}

static const char *fmtFmcpResultCode(uint8_t resCode)
{
    if (resCode == FMCP_RC_SUCCESS) {
        return "Success";
    } else if (resCode == FMCP_RC_OP_CODE_NOT_SUPPORTED) {
        return "Opcode not supported";
    } else if (resCode == FMCP_RC_INVALID_PARAMETER) {
        return "Invalid parameter";
    } else if (resCode == FMCP_RC_OPERATION_FAILED) {
        return "Operation Failed";
    } else if (resCode == FMCP_RC_CONTROL_NOT_PERMITTED) {
        return "Control not permitted";
    }

    return "???";
}

static const char *fmtFmcp(const FitMachCP *fmcp, int fmcpLen)
{
    static char buf[512];
    FmtBuf fmtBuf;
    int parmLen = fmcpLen - sizeof (FitMachCP);

    fmtBufInit(&fmtBuf, buf, sizeof (buf));

    fmtBufAppend(&fmtBuf, "opCode: 0x%02x (%s)\n", fmcp->opCode, fmtFmcpOpCode(fmcp->opCode));
    if (fmcp->opCode == FMCP_SET_TGT_RESISTANCE) {
        fmtBufAppend(&fmtBuf, "targetResistance: %u\n", getUINT16(fmcp->parm));
    } else if (fmcp->opCode == FMCP_SET_TGT_POWER) {
        fmtBufAppend(&fmtBuf, "targetPower: %u [W]\n", getUINT16(fmcp->parm));
    } else if (fmcp->opCode == FMCP_SET_INDOOR_BIKE_SIM_PARMS) {
        const IndBikeSimParms *ibsp = (IndBikeSimParms *) fmcp->parm;
        fmtBufAppend(&fmtBuf, "%s", fmtIndBikeSimParms(ibsp));
    } else if (fmcp->opCode == FMCP_SET_WHEEL_CIRCUMFERENCE) {
        fmtBufAppend(&fmtBuf, "wheelCircumference: %u [mm]\n", getUINT16(fmcp->parm));
    } else if (parmLen != 0) {
        fmtBufAppend(&fmtBuf, "parm: ");
        fmtBufHexDump(&fmtBuf, fmcp->parm, parmLen);
        fmtBufAppend(&fmtBuf, "\n");
    }

    return fmtBuf.buf;
}

static const char *fmtCyclingPowerMeasurement(const CycPowerMeas *cpm, size_t cpmLen)
{
    static char buf[256];
    FmtBuf fmtBuf;
    uint16_t flags = getUINT16(cpm->flags);
    BinBuf binBuf;

    fmtBufInit(&fmtBuf, buf, sizeof (buf));
    binBufInit(&binBuf, (uint8_t *) cpm->data, (cpmLen - sizeof (cpm->flags) - sizeof (cpm->instPower)), littleEndian);

    fmtBufAppend(&fmtBuf, "flags: 0x%04x\n", flags);
    fmtBufAppend(&fmtBuf, "instPower: %u [W]\n", getUINT16(cpm->instPower));
    if (flags & CPM_PEDAL_POWER_BALANCE) {
        fmtBufAppend(&fmtBuf, "pedalPowerBal: %.2lf [%%] (%s)\n", (binBufGetUINT8(&binBuf) / 2.0), (flags & CPM_PEDAL_POWER_BALANCE_REFERENCE) ? "left" : "undef");
    }
    if (flags & CPM_ACCUMMULATED_TORQUE) {
        fmtBufAppend(&fmtBuf, "accumTorque: %.3lf [Nm] (%s)\n", (binBufGetUINT16(&binBuf) / 32.0), (flags & CPM_ACCUMMULATED_TORQUE_SOURCE) ? "crank" : "wheel");
    }
    if (flags & CPM_WHEEL_REVOLUTION_DATA) {
        fmtBufAppend(&fmtBuf, "wheelRevolData: %u [revol], %.3lf [s]\n", binBufGetUINT32(&binBuf), (binBufGetUINT16(&binBuf) / 2048.0));
    }
    if (flags & CPM_CRANK_REVOLUTION_DATA) {
        fmtBufAppend(&fmtBuf, "crankRevolData: %u [revol], %.3lf [s]\n", binBufGetUINT16(&binBuf), (binBufGetUINT16(&binBuf) / 1024.0));
    }
    if (flags & CPM_EXTREME_FORCE_MAGNITUDES) {
        int16_t maxForceMagnitude = binBufGetUINT16(&binBuf);
        int16_t minForceMagnitude = binBufGetUINT16(&binBuf);
        fmtBufAppend(&fmtBuf, "maxForce: %d [N]\n", maxForceMagnitude);
        fmtBufAppend(&fmtBuf, "minForce: %d [N]\n", minForceMagnitude);
    }
    if (flags & CPM_EXTREME_TORQUE_MAGNITUDES) {
        int16_t maxTorqueMagnitude = binBufGetUINT16(&binBuf);
        int16_t minTorqueMagnitude = binBufGetUINT16(&binBuf);
        fmtBufAppend(&fmtBuf, "maxTorque: %.3lf [Nm]\n", maxTorqueMagnitude / 32.0);
        fmtBufAppend(&fmtBuf, "minTorque: %.3lf [Nm]\n", minTorqueMagnitude / 32.0);
    }
    if (flags & CPM_EXTREME_ANGLES) {
        uint32_t extremeAngles = binBufGetUINT24(&binBuf);
        fmtBufAppend(&fmtBuf, "maxAngle: %u [deg]\n", (extremeAngles & 0x000fff));
        fmtBufAppend(&fmtBuf, "minAngle: %u [deg]\n", (extremeAngles >> 12));
    }
    // TBD:
    //   CPM_TOP_DEAD_SPOT_ANGLE
    //   CPM_BOTTOM_DEAD_SPOT_ANGLE
    //   CPM_ACCUMMULATED_ENERGY
    //   CPM_OFFSET_COMPENSATION_INDICATOR

    return fmtBuf.buf;
}

static const char *fmtCycPowerCPOpCode(uint8_t opCode)
{
    const char *name = "???";

    static const char *opCodeNameTbl[] = {
        [CPCP_SET_CUMULATIVE_VALUE] = "Set Cumulative Value",
        [CPCP_UPDATE_SENSOR_LOCATION] = "Update Sensor Location",
        [CPCP_REQ_SUPPORTED_SENSOR_LOCATIONS] = "Request Supported Sensor Locations",
        [CPCP_SET_CRANK_LENGTH] = "Set Crank Length",
        [CPCP_REQ_CRANK_LENGTH] = "Request Crank Length",
        [CPCP_SET_CHAIN_LENGTH] = "Set Chain Length",
        [CPCP_REQ_CHAIN_LENGTH] = "Request Chain Length",
        [CPCP_SET_CHAIN_WEIGHT] = "Set Chain Weight",
        [CPCP_REQ_CHAIN_WEIGHT] = "Request Chain Weight",
        [CPCP_SET_SPAN_LENGTH] = "Set Span Length",
        [CPCP_REQ_SPAN_LENGTH] = "Request Span Length",
        [CPCP_START_OFFSET_COMPENSATION] = "Start Offset Compensation",
        [CPCP_MASK_CPM_CHARACTERISTICS] = "Mask Cycling Power Measurement Charactersitics",
        [CPCP_REQ_SAMPLING_RATE] = "Request Sampling Rate",
        [CPCP_REQ_FACTORY_CALIBRATION_DATE] = "Request Factory Calibration Date",
        [CPCP_START_ENH_OFFSET_COMPENSATION] = "Start Enhanced Offset Compensation",
    };

    if ((opCode >= CPCP_SET_CUMULATIVE_VALUE) && (opCode <= CPCP_START_ENH_OFFSET_COMPENSATION))
        name = opCodeNameTbl[opCode];
    else if (opCode == CPCP_RESPONSE_CODE)
        name = "Response Code";

    return name;
}

static const char *fmtCycPowerCP(const CycPowerCP *cpcp, int cpcpLen)
{
    static char buf[512];
    FmtBuf fmtBuf;
    int parmLen = cpcpLen - sizeof (CycPowerCP);

    fmtBufInit(&fmtBuf, buf, sizeof (buf));

    fmtBufAppend(&fmtBuf, "opCode: 0x%02x (%s)\n", cpcp->opCode, fmtCycPowerCPOpCode(cpcp->opCode));
    if (parmLen != 0) {
        fmtBufAppend(&fmtBuf, "parm: ");
        fmtBufHexDump(&fmtBuf, cpcp->parm, parmLen);
        fmtBufAppend(&fmtBuf, "\n");
    }

    return fmtBuf.buf;
}

static const char *fmtCyclingPowerFeatures(uint32_t flags)
{
    static char buf[256];
    FmtBuf fmtBuf;

    fmtBufInit(&fmtBuf, buf, sizeof (buf));

    if (flags & CPF_PEDAL_POWER_BALANCE) {
        fmtBufAppend(&fmtBuf, "PEDAL_POWER_BALANCE,");
    }
    if (flags & CPF_ACCUMMULATED_TORQUE) {
        fmtBufAppend(&fmtBuf, "ACCUMMULATED_TORQUE,");
    }
    if (flags & CPF_WHEEL_REVOLUTION_DATA) {
        fmtBufAppend(&fmtBuf, "WHEEL_REVOLUTION_DATA,");
    }
    if (flags & CPF_CRANK_REVOLUTION_DATA) {
        fmtBufAppend(&fmtBuf, "CRANK_REVOLUTION_DATA,");
    }
    if (flags & CPF_EXTREME_MAGNITUDE) {
        fmtBufAppend(&fmtBuf, "EXTREME_MAGNITUDE,");
    }
    if (flags & CPF_EXTREME_ANGLES) {
        fmtBufAppend(&fmtBuf, "EXTREME_ANGLES,");
    }
    if (flags & CPF_TOP_BOTTOM_DEAD_SPOT_ANGLES) {
        fmtBufAppend(&fmtBuf, "TOP_BOTTOM_DEAD_SPOT_ANGLES,");
    }
    if (flags & CPF_ACCUMMULATED_ENERGY) {
        fmtBufAppend(&fmtBuf, "ACCUMMULATED_ENERGY,");
    }
    if (flags & CPF_OFFSET_COMPENSTATION_INDICATOR) {
        fmtBufAppend(&fmtBuf, "OFFSET_COMPENSTATION_INDICATOR,");
    }
    if (flags & CPF_OFFSET_COMPENSATION) {
        fmtBufAppend(&fmtBuf, "OFFSET_COMPENSATION,");
    }
    if (flags & CPF_CONTENT_MASKING) {
        fmtBufAppend(&fmtBuf, "CONTENT_MASKING,");
    }
    if (flags & CPF_MULTIPLE_SENSOR_LOCATION) {
        fmtBufAppend(&fmtBuf, "MULTIPLE_SENSOR_LOCATION,");
    }
    if (flags & CPF_CRANK_LENGTH_ADJUSTMENT) {
        fmtBufAppend(&fmtBuf, "CRANK_LENGTH_ADJUSTMENT,");
    }
    if (flags & CPF_CHAIN_LENGTH_ADJUSTMENT) {
        fmtBufAppend(&fmtBuf, "CHAIN_LENGTH_ADJUSTMENT,");
    }
    if (flags & CPF_CHAIN_WEIGHT_ADJUSTMENT) {
        fmtBufAppend(&fmtBuf, "CHAIN_WEIGHT_ADJUSTMENT,");
    }
    if (flags & CPF_SPAN_LENGHT_ADJUSTMENT) {
        fmtBufAppend(&fmtBuf, "SPAN_LENGHT_ADJUSTMENT,");
    }
    if (flags & CPF_SENSOR_MEASUREMENT_CONTEXT) {
        fmtBufAppend(&fmtBuf, "TORQUE_BASED,");
    } else {
        fmtBufAppend(&fmtBuf, "FORCE_BASED,");
    }
    if (flags & CPF_INST_MEASUREMENT_DIRECTION) {
        fmtBufAppend(&fmtBuf, "INST_MEASUREMENT_DIRECTION,");
    }
    if (flags & CPF_FACTORY_CALIBRATION_DATE) {
        fmtBufAppend(&fmtBuf, "FACTORY_CALIBRATION_DATE,");
    }
    if (flags & CPF_ENHANCED_OFFSET_COMPENSATION) {
        fmtBufAppend(&fmtBuf, "ENHANCED_OFFSET_COMPENSATION,");
    }

    fmtBuf.buf[fmtBuf.offset - 1] = '\0';

    return fmtBuf.buf;
}

static const char *fmtIbdFlags(uint16_t flags)
{
    static char buf[512];
    FmtBuf fmtBuf;

    fmtBufInit(&fmtBuf, buf, sizeof (buf));

    if (!(flags & IBD_MORE_DATA)) {
        fmtBufAppend(&fmtBuf, "INSTANTANEOUS_SPEED,");
    }
    if (flags & IBD_AVERAGE_SPEED) {
        fmtBufAppend(&fmtBuf, "AVERAGE_SPEED,");
    }
    if (flags & IBD_INSTANTANEOUS_CADENCE) {
        fmtBufAppend(&fmtBuf, "INSTANTANEOUS_CADENCE,");
    }
    if (flags & IBD_AVERAGE_CADENCE) {
        fmtBufAppend(&fmtBuf, "AVERAGE_CADENCE,");
    }
    if (flags & IBD_TOTAL_DISTANCE) {
        fmtBufAppend(&fmtBuf, "TOTAL_DISTANCE,");
    }
    if (flags & IBD_RESISTANCE_LEVEL) {
        fmtBufAppend(&fmtBuf, "RESISTANCE_LEVEL,");
    }
    if (flags & IBD_INSTANTANEOUS_POWER) {
        fmtBufAppend(&fmtBuf, "INSTANTANEOUS_POWER,");
    }
    if (flags & IBD_AVERAGE_POWER) {
        fmtBufAppend(&fmtBuf, "AVERAGE_POWER,");
    }
    if (flags & IBD_EXPENDED_ENERGY) {
        fmtBufAppend(&fmtBuf, "EXPENDED_ENERGY,");
    }
    if (flags & IBD_HEART_RATE) {
        fmtBufAppend(&fmtBuf, "HEART_RATE,");
    }
    if (flags & IBD_METABOLIC_EQUIVALENT) {
        fmtBufAppend(&fmtBuf, "METABOLIC_EQUIVALENT,");
    }
    if (flags & IBD_ELAPSED_TIME) {
        fmtBufAppend(&fmtBuf, "ELAPSED_TIME,");
    }
    if (flags & IBD_REMAINING_TIME) {
        fmtBufAppend(&fmtBuf, "REMAINING_TIME,");
    }

    fmtBuf.buf[fmtBuf.offset - 1] = '\0';

    return fmtBuf.buf;
}

static const char *fmtIndoorBikeData(const IndoorBikeData *ibd, size_t ibdLen)
{
    static char buf[512];
    FmtBuf fmtBuf;
    uint16_t flags = getUINT16(ibd->flags);
    BinBuf binBuf;

    fmtBufInit(&fmtBuf, buf, sizeof (buf));
    binBufInit(&binBuf, (uint8_t *) ibd->data, (ibdLen - sizeof (ibd->flags)), littleEndian);

    fmtBufAppend(&fmtBuf, "flags: 0x%04x [%s]\n", flags, fmtIbdFlags(flags));
    if (!(flags & IBD_MORE_DATA)) {
        fmtBufAppend(&fmtBuf, "instSpeed: %.3lf [kph]\n", (binBufGetUINT16(&binBuf) / 100.0));
    }
    if (flags & IBD_AVERAGE_SPEED) {
        fmtBufAppend(&fmtBuf, "avgSpeed: %.3lf [kph]\n", (binBufGetUINT16(&binBuf) / 100.0));
    }
    if (flags & IBD_INSTANTANEOUS_CADENCE) {
        fmtBufAppend(&fmtBuf, "instCadence: %u [rpm]\n", (binBufGetUINT16(&binBuf) / 2));
    }
    if (flags & IBD_AVERAGE_CADENCE) {
        fmtBufAppend(&fmtBuf, "avgCadence: %u [rpm]\n", (binBufGetUINT16(&binBuf) / 2));
    }
    if (flags & IBD_TOTAL_DISTANCE) {
        fmtBufAppend(&fmtBuf, "totalDistance: %u [m]\n", binBufGetUINT24(&binBuf));
    }
    if (flags & IBD_RESISTANCE_LEVEL) {
        fmtBufAppend(&fmtBuf, "resistanceLevel: %u\n", binBufGetUINT8(&binBuf));
    }
    if (flags & IBD_INSTANTANEOUS_POWER) {
        fmtBufAppend(&fmtBuf, "instPower: %u [W]\n", binBufGetUINT16(&binBuf));
    }
    if (flags & IBD_AVERAGE_POWER) {
        fmtBufAppend(&fmtBuf, "avgPower: %u [W]\n", binBufGetUINT16(&binBuf));
    }
    if (flags & IBD_EXPENDED_ENERGY) {
        fmtBufAppend(&fmtBuf, "expEnergy: %u [kg.cal]\n", binBufGetUINT16(&binBuf));
    }
    if (flags & IBD_HEART_RATE) {
        fmtBufAppend(&fmtBuf, "heartRate: %u [bpm]\n", binBufGetUINT8(&binBuf));
    }
    if (flags & IBD_METABOLIC_EQUIVALENT) {
        fmtBufAppend(&fmtBuf, "metabEquiv: %.3lf [me]\n", (binBufGetUINT8(&binBuf) / 10.0));
    }
    if (flags & IBD_ELAPSED_TIME) {
        fmtBufAppend(&fmtBuf, "elapsedTime: %u [s]\n", binBufGetUINT16(&binBuf));
    }
    if (flags & IBD_REMAINING_TIME) {
        fmtBufAppend(&fmtBuf, "remainTime: %u [s]\n", binBufGetUINT16(&binBuf));
    }

    return fmtBuf.buf;
}

static const char *fmtCpsExt(const CpsExt *cpsExt, int dataLen)
{
    uint16_t val16;
    static char buf[64];
    FmtBuf fmtBuf;

    fmtBufInit(&fmtBuf, buf, sizeof (buf));

    switch (cpsExt->opCode) {
    case REQ_CONTROL: {
        val16 = getUINT16(&cpsExt->data[0]);
        fmtBufAppend(&fmtBuf, "flags: 0x%04x", (unsigned) val16);
        break;
    };
    case SET_LOAD_INTENSITY: {
        val16 = getUINT16(&cpsExt->data[0]);
        fmtBufAppend(&fmtBuf, "loadIntensity: %u", (unsigned) val16);
        break;
    };
    case SET_LOAD_LEVEL: {
        fmtBufAppend(&fmtBuf, "loadLevel: %u", (unsigned) cpsExt->data[1]);
        break;
    };
    case SET_LOAD_ERG: {
        val16 = getUINT16(&cpsExt->data[0]);
        fmtBufAppend(&fmtBuf, "ergLoad: %u", (unsigned) val16);
        break;
    };
    case SET_RIDER_DATA: {
        uint16_t valWeight = getUINT16(&cpsExt->data[0]);   // [ kg x 100]
        uint16_t valCRR = getUINT16(&cpsExt->data[2]);      // [ unitless x 10000 ]
        uint16_t valCWR = getUINT16(&cpsExt->data[4]);      // [ kg/m x 1000 ]
        fmtBufAppend(&fmtBuf, "weight: %.3f [kg]\ncrr: %.5f\ncwr=%.5f [kg/m]",
                ((float) valWeight / 100.0),
                ((float) valCRR / 10000.0),
                ((float) valCWR / 1000.0));
        break;
    }
    case SET_GRADIENT: {
        int16_t valGradient = getSINT16(&cpsExt->data[0]);
        float gradient = (((float) valGradient / 32768.0) - 1.0) * 100.0;
        if (gradient > 100.0)
            gradient = 100.0;
        else if (gradient < -100.0)
            gradient = -100.0;
        fmtBufAppend(&fmtBuf, "gradient: %.2f [%%]", gradient);
        break;
    }
    case SET_WIND_SPEED: {
        int16_t valWindSpeed = getSINT16(&cpsExt->data[0]);
        fmtBufAppend(&fmtBuf, "windSpeed: %.3f [m/s]", (((float) valWindSpeed / 1000.0) - 32.768));
        break;
    }
    case SET_WHEEL_CIRCUMFERENCE: { // [ mm x 10 ]
        val16 = getUINT16(&cpsExt->data[0]);
        fmtBufAppend(&fmtBuf, "wheelCircumference: %u [mm]", (unsigned) (val16 / 10));
        break;
    };
    default:
        fmtBufAppend(&fmtBuf, "Unhandled op code 0x%02x", cpsExt->opCode);
    }

    return fmtBuf.buf;
}

static const char *fmtButtonStatus(const ButtonStatus *bs, size_t ibdLen)
{
    static char buf[64];
    FmtBuf fmtBuf;
    uint16_t flags = getUINT16(bs->flags);

    fmtBufInit(&fmtBuf, buf, sizeof (buf));

    fmtBufAppend(&fmtBuf, "flags: 0x%04x\n", flags);
    fmtBufAppend(&fmtBuf, "data: 0x%02x\n", bs->data);

    return fmtBuf.buf;
}

static void hexDump(const void *pBuf, int bufLen)
{
    const uint8_t *p = pBuf;
    char ascii[17];

    while (bufLen) {
        int numBytes = (bufLen >= 16) ? 16 : bufLen;
        int n;
        bufLen -= numBytes;
        for (n = 0; n < numBytes; n++) {
            uint8_t byte = *p++;
            printf("%02x ", byte);
            ascii[n] = isprint(byte) ? byte : '.';
            if (n == 7)
                printf(" ");
        }
        ascii[n] = '\0';
        while (n < 16) {
            printf("   ");
            if (n++ == 7)
                printf(" ");
        }
        printf("   %s\n", ascii);
    }
}

static void dirconDumpDiscoverServicesReqMesg(const DirconMesg *pMesg, int mesgLen)
{
    // Nothing to dissect
}

static void dirconDumpDiscoverCharacteristicsReqMesg(const DirconMesg *pMesg, int mesgLen)
{
    const DiscCharsMesg *mesg = (DiscCharsMesg *) pMesg;
    fmtBufAppend(fmtBuf, "svc: %s (%s)\n", fmtUuid128(&mesg->svcUuid), fmtUuid128Name(&mesg->svcUuid));
}

static void dirconDumpReadCharacteristicReqMesg(const DirconMesg *pMesg, int mesgLen)
{
    const ReadCharMesg *mesg = (ReadCharMesg *) pMesg;
    fmtBufAppend(fmtBuf, "chr: %s (%s)\n", fmtUuid128(&mesg->chrUuid), fmtUuid128Name(&mesg->chrUuid));
}

static void dirconDumpWriteCharacteristicReqMesg(const DirconMesg *pMesg, int mesgLen)
{
    const WriteCharMesg *mesg = (WriteCharMesg *) pMesg;
    uint16_t uuid16;
    size_t dataLen = (mesgLen - sizeof (Uuid128));

    fmtBufAppend(fmtBuf, "chr: %s (%s)\n", fmtUuid128(&mesg->chrUuid), fmtUuid128Name(&mesg->chrUuid));
    uuid16 = uuid128ToUint16(&mesg->chrUuid);
    if (uuid16 == cyclingPowerControlPoint) {
        const CycPowerCP *cpcp = (CycPowerCP *) mesg->data;
        fmtBufAppend(fmtBuf, "%s", fmtCycPowerCP(cpcp, dataLen));
    } else if (uuid16 == weight) {
        fmtBufAppend(fmtBuf, "weight: %.3lf [kg]", (getUINT16(mesg->data) * 0.005));
    } else if (uuid16 == fitnessMachineControlPoint) {
        const FitMachCP *fmcp = (FitMachCP *) mesg->data;
        fmtBufAppend(fmtBuf, "%s", fmtFmcp(fmcp, dataLen));
    } else if (uuid16 == wahooCpsExt) {
        const CpsExt *cpsExt = (CpsExt *) mesg->data;
        fmtBufAppend(fmtBuf, "%s", fmtCpsExt(cpsExt, dataLen));
    } else {
        fmtBufHexDump(fmtBuf, mesg->data, dataLen);
    }
    fmtBufAppend(fmtBuf, "\n");
}

static void dirconDumpEnableCharacteristicNotificationsReqMesg(const DirconMesg *pMesg, int mesgLen)
{
    const EnCharNotMesg *mesg = (EnCharNotMesg *) pMesg;
    fmtBufAppend(fmtBuf, "chr: %s (%s)\n", fmtUuid128(&mesg->chrUuid), fmtUuid128Name(&mesg->chrUuid));
    fmtBufAppend(fmtBuf, "enable: %u\n", (mesg->enable & 0x01));
}

static void dirconDumpUnsolicitedCharacteristicNotificationReqMesg(const DirconMesg *pMesg, int mesgLen)
{
    const UnsCharNot *mesg = (UnsCharNot *) pMesg;
    uint16_t uuid16;
    size_t dataLen = (mesgLen - sizeof (Uuid128));

    fmtBufAppend(fmtBuf, "chr: %s (%s)\n", fmtUuid128(&mesg->chrUuid), fmtUuid128Name(&mesg->chrUuid));
    uuid16 = uuid128ToUint16(&mesg->chrUuid);
    if (uuid16 == heartRateMeasurement) {
        // Heart Rate Measurement (Pat's Hack)
        fmtBufAppend(fmtBuf, "heartRate: %u [bpm]", getUINT8(mesg->data));
    } else if (uuid16 == cyclingPowerMeasurement) {
        // Cycling Power Measurement
        const CycPowerMeas *cpm = (CycPowerMeas *) mesg->data;
        fmtBufAppend(fmtBuf, "%s", fmtCyclingPowerMeasurement(cpm, dataLen));
    } else if (uuid16 == indoorBikeData) {
        // Indoor Bike Data
        const IndoorBikeData *ibd = (IndoorBikeData *) mesg->data;
        fmtBufAppend(fmtBuf, "%s", fmtIndoorBikeData(ibd, dataLen));
    } else if (uuid16 == fitnessMachineControlPoint) {
        // // Fitness Machine Control Point Procedure Complete Indication
        FmcpInd *fmcpInd = (FmcpInd *) mesg->data;
        if (fmcpInd->respCode == FMCP_RESPONSE_CODE) {
            fmtBufAppend(fmtBuf, "reqOpCode: %s\nresultCode: %s (0x%02x)",
                    fmtFmcpOpCode(fmcpInd->reqOpCode), fmtFmcpResultCode(fmcpInd->resultCode), fmcpInd->resultCode);
        } else {
            fmtBufAppend(fmtBuf, "respCode=0x%02x", fmcpInd->respCode);
        }
    } else if (uuid16 == fitnessMachineStatus) {
        // Fitness Machine Status
        FitMachStatus *fmStat = (FitMachStatus *) mesg->data;
        fmtBufAppend(fmtBuf, "opCode: 0x%02x", fmStat->opCode);
    } else if (uuid16 == wahooButtonStatus) {
        const ButtonStatus *bs = (ButtonStatus *) mesg->data;
        fmtBufAppend(fmtBuf, "%s", fmtButtonStatus(bs, dataLen));
    } else {
        fmtBufHexDump(fmtBuf, mesg->data, dataLen);
    }
    fmtBufAppend(fmtBuf, "\n");
}

static void dirconDumpDiscoverServicesRespMesg(const DirconMesg *pMesg, int mesgLen)
{
    const DiscSvcsMesg *mesg = (DiscSvcsMesg *) pMesg;
    const Uuid128 *svcUuid = mesg->svcUuid;

    while (mesgLen >= sizeof (Uuid128)) {
        fmtBufAppend(fmtBuf, "svc: %s (%s)\n", fmtUuid128(svcUuid), fmtUuid128Name(svcUuid));
        svcUuid++;
        mesgLen -= sizeof (Uuid128);
    }
}

static void dirconDumpDiscoverCharacteristicsRespMesg(const DirconMesg *pMesg, int mesgLen)
{
    const DiscCharsMesg *mesg = (DiscCharsMesg *) pMesg;
    const Uuid128 *svcUuid = &mesg->svcUuid;
    const CharProp *charProp = mesg->charProp;

    fmtBufAppend(fmtBuf, "svc: %s (%s)\n", fmtUuid128(svcUuid), fmtUuid128Name(svcUuid));
    mesgLen -= sizeof (Uuid128);

    while (mesgLen >= sizeof (CharProp)) {
        fmtBufAppend(fmtBuf, "chr: %s (%s) [%s]\n", fmtUuid128(&charProp->chrUuid), fmtUuid128Name(&charProp->chrUuid), fmtCharProp(charProp->properties));
        charProp++;
        mesgLen -= sizeof (CharProp);
    }
}

static void dirconDumpReadCharacteristicRespMesg(const DirconMesg *pMesg, int mesgLen)
{
    const ReadCharMesg *mesg = (ReadCharMesg *) pMesg;
    uint16_t uuid16;
    size_t dataLen = (mesgLen - sizeof (Uuid128));

    fmtBufAppend(fmtBuf, "chr: %s (%s)\n", fmtUuid128(&mesg->chrUuid), fmtUuid128Name(&mesg->chrUuid));
    uuid16 = uuid128ToUint16(&mesg->chrUuid);
    if ((uuid16 == modelNumber) ||
        (uuid16 == serialNumber) ||
        (uuid16 == firmwareRevision) ||
        (uuid16 == hardwareRevision) ||
        (uuid16 == manufacturerName)) {
        for (int i = 0; i < dataLen; i++) {
            fmtBufAppend(fmtBuf, "%c", mesg->data[i]);
        }
    } else if (uuid16 == sensorLocation) {
        const SensorLocation *sl = (SensorLocation *) mesg->data;
        fmtBufAppend(fmtBuf, "sensorLocation: %u", sl->sensorLocation);
    } else if (uuid16 == cyclingPowerFeature) {
        const CycPowerFeat *cpf = (CycPowerFeat *) mesg->data;
        uint32_t cpFeat = getUINT32(cpf->flags) & ~CPF_RFU;
        fmtBufAppend(fmtBuf, "flags: 0x%08x [%s]\n", cpFeat, fmtCyclingPowerFeatures(cpFeat));
    } else if (uuid16 == weight) {
        fmtBufAppend(fmtBuf, "weight: %.3lf [kg]", (getUINT16(mesg->data) * 0.005));
    } else if (uuid16 == fitnessMachineFeature) {
        const FitMachFeat *fmf = (FitMachFeat *) mesg->data;
        fmtBufAppend(fmtBuf, "fitnessMachineFeatures: 0x%08x\n", (getUINT32(fmf->fmFeat) & ~FMF_RFU));
        fmtBufAppend(fmtBuf, "targetSettingFeatures: 0x%08x", (getUINT32(fmf->tsFeat) & ~TSF_RFU));
    } else if (uuid16 == indoorBikeData) {
        const IndoorBikeData *ibd = (IndoorBikeData *) mesg->data;
        fmtBufAppend(fmtBuf, "%s", fmtIndoorBikeData(ibd, dataLen));
    } else if (uuid16 == trainingStatus) {
        const TrainingStatus *trStat = (TrainingStatus *) mesg->data;
        int strLen = (dataLen - sizeof (TrainingStatus));
        fmtBufAppend(fmtBuf, "flags: 0x%02x\n", trStat->flags);
        fmtBufAppend(fmtBuf, "trainingStatus: 0x%02x", (trStat->trainingStatus & ~TST_RFU));
        if (strLen != 0) {
            for (int i = 0; i < strLen; i++) {
                fmtBufAppend(fmtBuf, "%c", mesg->data[i]);
            }
        }
    } else if (uuid16 == supportedResistanceLevelRange) {
        const ResistLevelRange *rlr = (ResistLevelRange *) mesg->data;
        fmtBufAppend(fmtBuf, "minimum: %u\n", rlr->minResLevel);
        fmtBufAppend(fmtBuf, "maximum: %u\n", rlr->maxResLevel);
        fmtBufAppend(fmtBuf, "minIncr: %u", rlr->incResLevel);
    } else if (uuid16 == supportedPowerRange) {
        const PowerRange *spr = (PowerRange *) mesg->data;
        fmtBufAppend(fmtBuf, "minimum: %d [W]\n", getSINT16(spr->minPower));
        fmtBufAppend(fmtBuf, "maximum: %d [W]\n", getSINT16(spr->maxPower));
        fmtBufAppend(fmtBuf, "minIncr: %u [W]", getUINT16(spr->incPower));
    } else {
        fmtBufHexDump(fmtBuf, mesg->data, dataLen);
    }
    fmtBufAppend(fmtBuf, "\n");
}

static void dirconDumpWriteCharacteristicRespMesg(const DirconMesg *pMesg, int mesgLen)
{
    const Uuid128 *charUUID = (Uuid128 *) pMesg->data;
    fmtBufAppend(fmtBuf, "chr: %s (%s)\n", fmtUuid128(charUUID), fmtUuid128Name(charUUID));
}

static void dirconDumpEnableCharacteristicNotificationsRespMesg(const DirconMesg *pMesg, int mesgLen)
{
    const Uuid128 *charUUID = (Uuid128 *) pMesg->data;
    fmtBufAppend(fmtBuf, "chr: %s (%s)\n", fmtUuid128(charUUID), fmtUuid128Name(charUUID));
}

static void dirconDumpUnsolicitedCharacteristicNotificationRespMesg(const DirconMesg *pMesg, int mesgLen)
{
    // N/A
}

void dirconDumpMesg(const CmdArgs *pArgs, PktInfo *pInfo, const struct timeval *ts,
                    const DirconMesg *pMesg, int dataLen)
{
    struct timeval relTs;
    int msgType = pMesg->msgType;
    int msgLen = (sizeof (DirconMesg) + dataLen);
    bool isRequest = false;

    // Match characteristic UUID ?
    if (pArgs->matchChrUuid) {
        if ((msgType == DiscoverServices) || (msgType == DiscoverCharacteristics)) {
            // No match
            return;
        }
        uint16_t uuid16 = uuid128ToUint16((Uuid128 *) pMesg->data);
        if (uuid16 != pArgs->chrUuid) {
            // No match
            return;
        }
    }

    // Determine if this is a request or a response based on the
    // Response Code, the sender's role (client or server) and
    // the Message ID...
    if (pInfo->srcDev == client) {
        isRequest = !! ((msgType == DiscoverServices) ||
                        (msgType == DiscoverCharacteristics) ||
                        (msgType == ReadCharacteristic) ||
                        (msgType == WriteCharacteristic) ||
                        (msgType == EnableCharacteristicNotifications));
    } else {
        isRequest = !! ((msgType == UnsolicitedCharacteristicNotification));
    }

    if (isRequest) {
        // Update the last request sequence number for
        // the source device...
        pInfo->srcDevCtx[pInfo->srcDev].lastReqSeqNum = pMesg->seqNum;
    }

    printf("\n");

    tvSub(&relTs, ts, &pInfo->baseTime);

    fmtBufClear(fmtBuf);

    fmtBufAppend(fmtBuf, "%d %ld.%06d %d: ", pInfo->ptkNum, relTs.tv_sec, (int) relTs.tv_usec, msgLen);
    fmtBufAppend(fmtBuf, "%s -> %s\n", fmtDevId(pInfo->srcDev), fmtDevId(pInfo->dstDev));
    fmtBufAppend(fmtBuf, "msgType: %s (0x%02x)\n", fmtMesgId(msgType), msgType);
    fmtBufAppend(fmtBuf, "seqNum: %u\n", pMesg->seqNum);
    if (!isRequest) {
        fmtBufAppend(fmtBuf, "respCode: %s\n", fmtRespCode(pMesg->respCode));
    }
    fmtBufAppend(fmtBuf, "dataLen: %u\n", dataLen);

    if (isRequest) {
        switch (msgType) {
        case DiscoverServices: { dirconDumpDiscoverServicesReqMesg(pMesg, dataLen); break; }
        case DiscoverCharacteristics: { dirconDumpDiscoverCharacteristicsReqMesg(pMesg, dataLen); break; }
        case ReadCharacteristic: { dirconDumpReadCharacteristicReqMesg(pMesg, dataLen); break; }
        case WriteCharacteristic: { dirconDumpWriteCharacteristicReqMesg(pMesg, dataLen); break; }
        case EnableCharacteristicNotifications: { dirconDumpEnableCharacteristicNotificationsReqMesg(pMesg, dataLen); break; }
        case UnsolicitedCharacteristicNotification: { dirconDumpUnsolicitedCharacteristicNotificationReqMesg(pMesg, dataLen); break; }
        default: break;
        }
    } else {
        switch (msgType) {
        case DiscoverServices: { dirconDumpDiscoverServicesRespMesg(pMesg, dataLen); break; }
        case DiscoverCharacteristics: { dirconDumpDiscoverCharacteristicsRespMesg(pMesg, dataLen); break; }
        case ReadCharacteristic: { dirconDumpReadCharacteristicRespMesg(pMesg, dataLen); break; }
        case WriteCharacteristic: { dirconDumpWriteCharacteristicRespMesg(pMesg, dataLen); break; }
        case EnableCharacteristicNotifications: { dirconDumpEnableCharacteristicNotificationsRespMesg(pMesg, dataLen); break; }
        case UnsolicitedCharacteristicNotification: { dirconDumpUnsolicitedCharacteristicNotificationRespMesg(pMesg, dataLen); break; }
        default: break;
        }
    }

    // Print the dissected message data
    fmtBufPrint(fmtBuf);

    if (pArgs->hexDumpMesg) {
        // Print a hex dump of the entire message
        printf("\n");
        hexDump(pMesg, msgLen);
    }
}


