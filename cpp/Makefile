CXX ?= g++
CXXFLAGS := -O3 -std=c++20 -Wall -Wextra -Werror
LDFLAGS := -lcrypto -lm

all: qshield_cpp qshield_bench

qshield_cpp: qshield_cpp.cpp
	$(CXX) $(CXXFLAGS) qshield_cpp.cpp -o qshield_cpp $(LDFLAGS)

qshield_bench: qshield_bench.cpp
	$(CXX) $(CXXFLAGS) qshield_bench.cpp -o qshield_bench $(LDFLAGS)

clean:
	rm -f qshield_cpp qshield_bench
