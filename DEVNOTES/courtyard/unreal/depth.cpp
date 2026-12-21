// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Record camera-space distance in each sparse frame's alpha channel.
// A logarithmic encoding preserves depth resolution at the doorstep.
#include "rays.h"
#include <iomanip>
#include <iostream>
#include <sstream>

namespace {
struct Span { size_t start,count; };
struct Leaf { Span faces; float pivot; RTCScene part; RTCGeometry actor; };
vector<Vertex> points;
vector<Face> faces;
RTCDevice device;

RTCScene piece(vector<Span> spans) {
    auto scene=rtcNewScene(device);
    for(Span span:spans) {
        if(!span.count)continue;
        if(span.start+span.count>faces.size())throw runtime_error("World mesh changed");
        auto mesh=rtcNewGeometry(device,RTC_GEOMETRY_TYPE_TRIANGLE);
        rtcSetSharedGeometryBuffer(mesh,RTC_BUFFER_TYPE_VERTEX,0,RTC_FORMAT_FLOAT3,
            points.data(),0,sizeof(Vertex),points.size());
        rtcSetSharedGeometryBuffer(mesh,RTC_BUFFER_TYPE_INDEX,0,RTC_FORMAT_UINT3,
            faces.data(),span.start*sizeof(Face),sizeof(Face),span.count);
        rtcCommitGeometry(mesh);
        rtcAttachGeometry(scene,mesh);
        rtcReleaseGeometry(mesh);
    }
    rtcCommitScene(scene);
    if(rtcGetDeviceError(device)!=RTC_ERROR_NONE)throw runtime_error("Invalid depth geometry");
    return scene;
}

struct Lens {
    unsigned width,height;
    float fov,reference;
    V eye,look;
    void expose(RTCScene scene,const string& destination) const {
        V forward=(look-eye).unit();
        V side=forward.cross({0,0,1}).unit();
        V down=forward.cross(side);
        float factor=2.f*tanf(.5f*fov*3.14159265f/180.f)/width;
        vector<uint8_t> depths(size_t(width)*height);
        parallel(depths.size(),[&](size_t i){
            float u=(float(i%width)+.5f-.5f*width)*factor;
            float v=(float(i/width)+.5f-.5f*height)*factor;
            V d=forward+side*u+down*v;
            // The dot product with forward is one. The intersection
            // parameter equals the Z coordinate of the projected point.
            RTCRayHit hit;
            hit.ray={eye.x,eye.y,eye.z,.21f,d.x,d.y,d.z,0.f,50000.f,~0u,0,0};
            hit.hit.geomID=RTC_INVALID_GEOMETRY_ID;
            rtcIntersect1(scene,&hit);
            if(hit.hit.geomID!=RTC_INVALID_GEOMETRY_ID) {
                float code=162.f+66.f*log2f(hit.ray.tfar/reference);
                depths[i]=uint8_t(clamp(roundf(code),4.f,254.f));
            }
        });
        ofstream out(destination,ios::binary);
        out<<"P5\n"<<width<<" "<<height<<"\n255\n";
        out.write(reinterpret_cast<const char*>(depths.data()),depths.size());
        if(!out)throw runtime_error("Cannot save depth plane");
    }
};
} // namespace

int main(int argc,char** argv) {
    if(argc!=3)return 2;
    ifstream world(argv[1],ios::binary);
    read(world,points);
    read(world,faces);
    Leaf leaves[2]{};
    float pin,back;
    Lens camera{};
    cin>>camera.width>>camera.height>>pin>>back;
    for(auto& l:leaves)cin>>l.faces.start>>l.faces.count;
    if(!cin||!camera.width||!camera.height||camera.width>8192||camera.height>8192)
        throw runtime_error("Invalid depth manifest");
    device=rtcNewDevice("threads=6");
    if(!device)throw runtime_error("Could not start Embree");
    auto a=leaves[0].faces,b=leaves[1].faces;
    if(a.start>b.start)swap(a,b);
    if(a.start+a.count>b.start||b.start+b.count>faces.size())throw runtime_error("Overlapping leaves");
    auto scene=piece({{0,a.start},{a.start+a.count,b.start-a.start-a.count},
                       {b.start+b.count,faces.size()-b.start-b.count}});
    for(auto& l:leaves){
        l.pivot=(&l==leaves?-1.f:1.f)*pin;
        l.part=piece({l.faces});
        l.actor=rtcNewGeometry(device,RTC_GEOMETRY_TYPE_INSTANCE);
        rtcSetGeometryInstancedScene(l.actor,l.part);
        rtcAttachGeometry(scene,l.actor);
    }
    unsigned index;
    while(cin>>index) {
        auto& p=camera.eye;
        auto& q=camera.look;
        cin>>p.x>>p.y>>p.z>>q.x>>q.y>>q.z>>camera.fov>>camera.reference;
        for(auto& l:leaves) {
            float yaw=0;
            cin>>yaw;
            yaw*=l.pivot<0?1.f:-1.f;
            float x=l.pivot,c=cosf(yaw),s=sinf(yaw);
            float affine[12]={c,-s,0,x*(1-c)+back*s, s,c,0,back*(1-c)-x*s, 0,0,1,0};
            rtcSetGeometryTransform(l.actor,0,RTC_FORMAT_FLOAT3X4_ROW_MAJOR,affine);
            rtcCommitGeometry(l.actor);
        }
        if(!cin)throw runtime_error("Incomplete camera key");
        rtcCommitScene(scene);
        if(rtcGetDeviceError(device)!=RTC_ERROR_NONE)throw runtime_error("Invalid door pose");
        ostringstream filename;
        filename<<argv[2]<<"/"<<setfill('0')<<setw(4)<<index<<".pgm";
        camera.expose(scene,filename.str());
    }
    for(auto& l:leaves) {
        rtcReleaseGeometry(l.actor);
        rtcReleaseScene(l.part);
    }
    rtcReleaseScene(scene);
    rtcReleaseDevice(device);
    return 0;
}
