CXX ?= g++
CXXFLAGS := -O3 -std=c++20 -Wall -Wextra -Werror
LDFLAGS := -lcrypto -lm

all: qshield_cpp

qshield_cpp: qshield_cpp.cpp
	$(CXX) $(CXXFLAGS) qshield_cpp.cpp -o qshield_cpp $(LDFLAGS)

clean:
	rm -f qshield_cpp
