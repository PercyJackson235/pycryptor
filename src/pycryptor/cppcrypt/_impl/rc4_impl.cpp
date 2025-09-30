#include "rc4_impl.hpp"
#include <algorithm>
#include <numeric>


std::array<unsigned char, 256> _generate_key(const unsigned char* key, long long int key_length) noexcept {
    std::array<unsigned char, 256> stream_key;
    std::iota(stream_key.begin(), stream_key.end(), 0);
    unsigned char j = 0;
    for (int i = 0; i < 256; ++i){
        j = j + stream_key[i] + key[i % key_length];
        std::swap(stream_key[j], stream_key[i]);
    }
    return stream_key;
}

void rc4(std::array<unsigned char, 256>& stream_key, const unsigned char* plaintext, size_t plaintext_length, unsigned char* result) noexcept {
    unsigned char temp, i = 0, j = 0;
    for (size_t index = 0; index < plaintext_length; ++index){
        j = j + stream_key[++i];
        std::swap(stream_key[i], stream_key[j]);
        temp = stream_key[i] + stream_key[j];
        result[index] = plaintext[index] ^ stream_key[temp];
    }
}

rc4_info rc4_stream(std::array<unsigned char, 256>& stream_key, const unsigned char* plaintext, size_t plaintext_length, unsigned char* result, unsigned char i, unsigned char j) noexcept {
    unsigned char temp;
    for (size_t index = 0; index < plaintext_length; ++index){
        j = j + stream_key[++i];
        std::swap(stream_key[i], stream_key[j]);
        temp = stream_key[i] + stream_key[j];
        result[index] = plaintext[index] ^ stream_key[temp];
    }
    return rc4_info{i, j};
}
