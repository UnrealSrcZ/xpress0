CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -pthread
TARGET = c2server

all: $(TARGET)

$(TARGET): server.cpp crypto.h
	$(CXX) $(CXXFLAGS) -o $@ server.cpp

clean:
	rm -f $(TARGET)
