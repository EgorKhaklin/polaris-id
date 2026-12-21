// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The same world mesh and camera coordinates feed both ray passes.
#pragma once
#include <embree4/rtcore.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
using namespace std;

struct V {
    float x,y,z;
    V operator+(V b) const { return {x+b.x,y+b.y,z+b.z}; }
    V operator-(V b) const { return {x-b.x,y-b.y,z-b.z}; }
    V operator*(float f) const { return {x*f,y*f,z*f}; }
    V cross(V b) const { return {y*b.z-z*b.y,z*b.x-x*b.z,x*b.y-y*b.x}; }
    float dot(V b) const { return x*b.x+y*b.y+z*b.z; }
    V unit() const { return *this*(1.f/sqrtf(max(.00000001f,dot(*this)))); }
};

struct Face { uint32_t a,b,c; float glow; };
struct Vertex { V p,n; };
template <typename F>
void parallel(size_t count, F fn) {
    atomic<size_t> offset{};
    auto worker=[&] {
        for(;;) {
            size_t start=offset.fetch_add(128,memory_order_relaxed);
            if(start>=count)return;
            for(size_t i=start;i<min(count,start+128);++i)fn(i);
        }
    };
    vector<thread> t;
    for(unsigned i=1;i<min(7u,max(1u,thread::hardware_concurrency()));i++)
        t.emplace_back(worker);
    worker();
    for(auto& task:t)task.join();
}

template<typename T>
void read(istream& stream,vector<T>& array) {
    uint32_t size;
    stream.read(reinterpret_cast<char*>(&size),4);
    if(!stream||size>50000000u)throw runtime_error("Invalid mesh count");
    array.resize(size);
    stream.read(reinterpret_cast<char*>(array.data()),size*sizeof(T));
    if(!stream)throw runtime_error("Incomplete mesh payload");
}

} // namespace
