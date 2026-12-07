CXX ?= g++
CXXFLAGS := -O3 -std=c++20 -Wall -Wextra -Werror
SANFLAGS := -O1 -g -std=c++20 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer
TSANFLAGS := -O1 -g -std=c++20 -Wall -Wextra -Werror -fsanitize=thread -pthread
LDFLAGS := -lcrypto -lm

all: qshield_cpp qshield_bench qshield_diff

qshield_cpp: qshield_cpp.cpp
	$(CXX) $(CXXFLAGS) qshield_cpp.cpp -o qshield_cpp $(LDFLAGS)

qshield_bench: qshield_bench.cpp
	$(CXX) $(CXXFLAGS) qshield_bench.cpp -o qshield_bench $(LDFLAGS)

qshield_diff: qshield_diff.cpp
	$(CXX) $(CXXFLAGS) qshield_diff.cpp -o qshield_diff $(LDFLAGS)

qshield_san: qshield_diff.cpp
	$(CXX) $(SANFLAGS) qshield_diff.cpp -o qshield_san $(LDFLAGS)

qshield_tsan: qshield_tsan.cpp
	$(CXX) $(TSANFLAGS) qshield_tsan.cpp -o qshield_tsan $(LDFLAGS)

qshield_pqsb_opt: qshield_pqsb_opt.cpp
	$(CXX) $(CXXFLAGS) -march=native -pthread qshield_pqsb_opt.cpp -o qshield_pqsb_opt $(LDFLAGS)

bench-pqsb: qshield_pqsb_opt
	./qshield_pqsb_opt --samples 30

test-sanitizers: qshield_san
	./qshield_san --self-test

test-tsan: qshield_tsan
	./qshield_tsan

clean:
	rm -f qshield_cpp qshield_bench qshield_diff qshield_san qshield_tsan qshield_pqsb_opt
