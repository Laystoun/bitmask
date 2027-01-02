/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v3.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/gpl-3.0.html
 */

#pragma once

#include <vector>
#include <cstdint>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <algorithm>

#include <sodium.h>

namespace fs = std::filesystem;

inline std::vector<uint8_t> make_name_block(const fs::path& rel) {
    std::u8string s = rel.generic_u8string();
    size_t len = s.size();
    if(len > 0xFFFF) throw std::runtime_error("filepath size > 65535 bytes");
    std::vector<uint8_t> v;
    v.push_back(static_cast<uint8_t>(len & 0xFF));
    v.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
    v.insert(v.end(),s.begin(),s.end());
    return v;
}

inline size_t parse_name_block(const uint8_t* data, size_t size, fs::path& rel) {
    if (size < 2) throw std::runtime_error("parse_name_block size error;");
    size_t len = data[0] | size_t(data[1]) << 8;
    if(len > size - 2) throw std::runtime_error("len > size in block");
    if(len == 0) {
        rel.clear();
        return 0x02;
    }
    rel=fs::path(std::u8string(data + 2, data + 2 + len));
    if (rel.is_absolute() || rel.has_root_name() || rel.has_root_directory())
        throw std::runtime_error("error: file with absolute path");
    for(const auto& part : rel)
        if(part=="..") throw std::runtime_error("dangerous path (file cannot be moved to '..')");
    return 2 + len;
}

inline fs::path unique_short_name(const fs::path& dir, const std::string& ext) {
    auto n = [&]() {
        uint8_t bytes[6];
        char hex[13];
        randombytes_buf(bytes, sizeof bytes);
        sodium_bin2hex(hex, sizeof hex, bytes, sizeof bytes);
        fs::path p = dir / (std::string(hex)+ext);
        return p;
    };
    for(int i = 0; i < 10; i++) {
        fs::path p = n();
        if(!fs::exists(p)) return p;
    }

    throw std::runtime_error("cannot create unique name");
}

inline fs::path normalize_root(const fs::path& p) {
    fs::path r = fs::absolute(p).lexically_normal();
    if(!r.has_filename()) r=r.parent_path();
    return r;
}

inline void remove_empty_dirs(const fs::path& root) {
    std::vector<fs::path> p;
    for(auto& path : fs::recursive_directory_iterator(root)) {
        if(path.is_directory() && !path.is_symlink()) {
            p.push_back(path.path());
        }
    }

    std::sort(p.rbegin(), p.rend());

    for(const auto& dir: p) {
        std::error_code ec;
        fs::remove(dir, ec);
    }

    std::error_code ec;
    fs::remove(root, ec);
}