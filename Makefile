
BIN_DIR = .
DEP_DIR = .
OBJ_DIR = .

OS := $(shell uname -o)

CFLAGS = -m64 -D_GNU_SOURCE -I. -ggdb -Wall -Werror -O0
LDFLAGS = -ggdb
LIBS =  

ifeq ($(OS),Cygwin)
	CFLAGS += -D__CYGWIN__
else
	LIBS += -lpcap
endif

SOURCES = $(wildcard *.c)
OBJECTS := $(patsubst %.c,$(OBJ_DIR)/%.o,$(SOURCES))
DEPS := $(patsubst %.c,$(DEP_DIR)/%.d,$(SOURCES))

# Rule to autogenerate dependencies files
$(DEP_DIR)/%.d: %.c
	@set -e; $(RM) $@; \
         $(CC) -MM $(CPPFLAGS) $< > $@.temp; \
         sed 's,\($*\)\.o[ :]*,$(OBJ_DIR)\/\1.o $@ : ,g' < $@.temp > $@; \
         $(RM) $@.temp

# Rule to generate object files
$(OBJ_DIR)/%.o: %.c
	$(CC) $(CFLAGS) -o $@ -c $<

all: dirconShark

dirconShark: $(OBJECTS) Makefile
	$(CC) $(LDFLAGS) -o $(BIN_DIR)/$@ $(OBJECTS) $(LIBS)

clean:
	$(RM) $(OBJECTS) $(DEP_DIR)/*.d $(BIN_DIR)/dircon

include $(DEPS)

