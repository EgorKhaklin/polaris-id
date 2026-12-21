// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
#pragma once
#include <algorithm>
#include <cmath>

struct Vec {
    float x=0, y=0, z=0;
    Vec operator+(Vec v) const {return {x+v.x,y+v.y,z+v.z};}
    Vec operator-(Vec v) const {return {x-v.x,y-v.y,z-v.z};}
    Vec operator*(float v) const {return {x*v,y*v,z*v};}
    Vec &operator+=(Vec v) {return *this=*this+v;}
    Vec &operator-=(Vec v) {return *this=*this-v;}
    Vec yaw(float theta) const {
        float c=std::cos(theta), s=std::sin(theta);
        return {c*x+s*z,y,c*z-s*x};
    }
};
inline float dot(Vec u,Vec v){return u.x*v.x+u.y*v.y+u.z*v.z;}
inline float len(Vec u){return std::sqrt(dot(u,u));}
inline Vec unit(Vec u){return u*(1.f/std::max(.00001f,len(u)));}
inline Vec cross(Vec a,Vec b){return {a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};}
inline float sat(float v){return std::clamp(v,0.f,1.f);}
inline float smooth(float v){v=sat(v);return v*v*(3.f-2.f*v);}
