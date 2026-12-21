// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
#include <metal_stdlib>
using namespace metal;
struct Instance {float4 blend,gram;};
struct Gradient {float4 x,y;};

// Integrate actual facet areas, projected roughness and the remaining
// narrow specular lobe. One thread handles one displaced parent face.
// This is a change of coordinates, not a Monte Carlo approximation.
kernel void crystals(const device Instance* parents [[buffer(0)]],
                      const device Gradient* basis [[buffer(1)]],
                      const device float* mass [[buffer(2)]],
                      device float4* output [[buffer(3)]],
                      uint j [[thread_position_in_grid]]) {
    Instance t=parents[j];
    float4 weights=t.blend, g=t.gram;
    float4 response=0.f;
    for(int k=0;k<1000;k++) {
        float x=dot(weights,basis[k].x);
        float y=dot(weights,basis[k].y);
        float slope=g.x*x*x+g.y*x*y+g.z*y*y;
        // The determinant in the tangent plane is unchanged by a
        // normal offset. Its value and the height derivatives must be
        // finite and strictly positive in area, even on the spire.
        float projected=g.w*mass[k];
        float square=1.f+max(0.f,slope);
        float area=sqrt(square);
        float mask=1.f-1.f/square;
        float spec=1.f/(1.f+74.f*mask);
        float valid=(projected>0.f && projected<1.e28f &&
                     slope>=-.00003f && slope<1.e16f) ? 1.f:0.f;
        response+=float4(float3(area,mask,spec)*mass[k],valid);
    }
    output[j]=response;
}
