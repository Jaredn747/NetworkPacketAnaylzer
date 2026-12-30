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
MAIN_TARGET = network_analyzer$(EXE)

.PHONY: all test gui live clean

all: $(TARGET)

# PCAP tests
$(TARGET): tests/capture_test.c $(SOURCES)
	$(CC) $(CFLAGS) tests/capture_test.c $(SOURCES) -o $@ $(LDLIBS)

test: $(TARGET)
	./$(TARGET)

# Live network interface discovery
$(MAIN_TARGET): src/main.c src/live_capture.c include/live_capture.h
	$(CC) $(CFLAGS) src/main.c src/live_capture.c -o $@ $(LDLIBS)

live: $(MAIN_TARGET)
	./$(MAIN_TARGET)

# Raylib GUI
gui:
	clang -Wall -Wextra -Iinclude -I/opt/homebrew/opt/raylib/include tests/gui_test.c src/gui.c src/capture.c src/parser.c src/statistics.c -L/opt/homebrew/opt/raylib/lib -lraylib -lpcap -framework Cocoa -framework IOKit -framework CoreVideo -framework OpenGL -o gui_test
	./gui_test

clean:
	rm -f capture_test capture_test.exe gui_test gui_test.exe network_analyzer network_analyzer.exe
