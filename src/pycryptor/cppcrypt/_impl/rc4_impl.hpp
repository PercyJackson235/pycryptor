#pragma once
#include <array>

struct rc4_info {
    unsigned char i{0};
    unsigned char j{0};
};


using StreamKeyBlock = std::array<unsigned char, 256>;

std::array<unsigned char, 256> _generate_key(const unsigned char* key, long long int key_length) noexcept;
void rc4(std::array<unsigned char, 256>& stream_key, const unsigned char* plaintext, size_t plaintext_length, unsigned char* result) noexcept;
rc4_info rc4_stream(std::array<unsigned char, 256>& stream_key, const unsigned char* plaintext, size_t plaintext_length, unsigned char* result, unsigned char i = 0, unsigned char j = 0) noexcept;
