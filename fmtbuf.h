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

#include <stdint.h>
#include <sys/types.h>

typedef struct FmtBuf {
    char *buf;
    size_t bufSize;
    int offset;
} FmtBuf;

__BEGIN_DECLS

extern FmtBuf *fmtBufNew(size_t bufSize);

extern void fmtBufFree(FmtBuf *fmtBuf);

extern void fmtBufInit(FmtBuf *fmtBuf, char *buf, size_t bufSize);

extern int fmtBufAppend(FmtBuf *fmtBuf, const char *fmt, ...) __attribute__ ((__format__ (__printf__, 2, 3)));

extern int fmtBufHexDump(FmtBuf *fmtBuf, const uint8_t *data, size_t len);

extern void fmtBufPrint(const FmtBuf *fmtBuf);

extern void fmtBufClear(FmtBuf *fmtBuf);

__END_DECLS
