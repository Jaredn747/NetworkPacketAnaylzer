
# Network Packet Analyzer

ifeq ($(OS),Windows_NT)
    CC = gcc
    EXE = .exe
else
    CC = clang
    EXE =
endif

CFLAGS = -Wall -Wextra -Iinclude
LDLIBS = -lpcap

SOURCES = src/capture.c src/parser.c src/statistics.c
TARGET = capture_test$(EXE)

.PHONY: all test clean

all: $(TARGET)

$(TARGET): tests/capture_test.c $(SOURCES)
	$(CC) $(CFLAGS) tests/capture_test.c $(SOURCES) -o $@ $(LDLIBS)

test: $(TARGET)
	./$(TARGET)

clean:
	rm -f capture_test capture_test.exe
