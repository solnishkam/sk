#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <ctime>

struct Zip {
    std::vector<uint8_t> b;
    struct E { std::string name; uint32_t off, crc, sz; };
    std::vector<E> ents;

    static uint32_t crc(const uint8_t* d, size_t n) {
        static uint32_t t[256]; static bool init = false;
        if (!init) { for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i; for (int k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
            t[i] = c; } init = true; }
        uint32_t c = 0xFFFFFFFF; for (size_t i = 0; i < n; i++) c = t[(c ^ d[i]) & 0xFF] ^ (c >> 8);
        return c ^ 0xFFFFFFFF;
    }
    void put(const void* p, size_t n) {
        auto* q = (uint8_t*)p; b.insert(b.end(), q, q + n);
    }
    void u16(uint16_t v) { put(&v, 2); }
    void u32(uint32_t v) { put(&v, 4); }

    void add(const std::string& name, const std::string& data) {
        E e{ name, (uint32_t)b.size(), crc((uint8_t*)data.data(), data.size()), (uint32_t)data.size() };
        u32(0x04034b50); u16(20); u16(0); u16(0); u16(0); u16(0);
        u32(e.crc); u32(e.sz); u32(e.sz); u16((uint16_t)name.size()); u16(0);
        put(name.data(), name.size()); put(data.data(), data.size());
        ents.push_back(e);
    }
    void add(const std::string& name, const std::wstring& path) {
        HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);
        if (f == INVALID_HANDLE_VALUE) return;
        DWORD sz = GetFileSize(f, 0); std::string d(sz, 0); DWORD r = 0;
        if (sz) ReadFile(f, &d[0], sz, &r, 0); CloseHandle(f);
        if (r) add(name, d);
    }
    std::string finish() {
        uint32_t cd = (uint32_t)b.size();
        for (auto& e : ents) {
            u32(0x02014b50); u16(20); u16(20); u16(0); u16(0); u16(0); u16(0);
            u32(e.crc); u32(e.sz); u32(e.sz); u16((uint16_t)e.name.size());
            u16(0); u16(0); u16(0); u16(0); u32(0); u32(e.off);
            put(e.name.data(), e.name.size());
        }
        uint32_t cs = (uint32_t)b.size() - cd;
        u32(0x06054b50); u16(0); u16(0); u16((uint16_t)ents.size()); u16((uint16_t)ents.size());
        u32(cs); u32(cd); u16(0);
        return std::string((char*)b.data(), b.size());
    }
};