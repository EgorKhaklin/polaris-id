// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Cosine-weighted visibility and indirect light transfer on the whole
// model, in centimetres. Direct lights cast their own shadows in UE.
#include "rays.h"

namespace {
struct Transfer { float close,sky,amber,reach; };
static_assert(sizeof(Face)==16 && sizeof(Vertex)==24 && sizeof(Transfer)==16);
using Sample=std::array<unsigned char,4>;
vector<Vertex> vertices;
vector<Face> faces;
RTCScene scene;
vector<Transfer> values;
vector<V> hemisphere;
constexpr float golden=2.399963229728653f;

struct Frame {
    V u,v,n;
    explicit Frame(V normal):n(normal) {
        // Orthonormal basis with a stable angular origin across adjacent
        // points on the same carved surface.
        float k=copysignf(1.f,n.z),a=-1.f/(k+n.z),b=n.x*n.y*a;
        u={1.f+k*n.x*n.x*a,k*b,-k*n.x};
        v={b,k+n.y*n.y*a,-n.y};
    }
    V rotate(V d) const { return u*d.x+v*d.y+n*d.z; }
};

inline bool intersect(V p,V d,RTCRayHit& hit,float far=4100.f) {
    hit.ray={p.x,p.y,p.z,.032f,d.x,d.y,d.z,0.f,far,~0u,0,0};
    hit.hit.geomID=RTC_INVALID_GEOMETRY_ID;
    rtcIntersect1(scene,&hit);
    return hit.hit.geomID!=RTC_INVALID_GEOMETRY_ID;
}

inline float horizon(V d) {
    return .13f+.87f*max(0.f,d.z);
}

inline Transfer incoming(V p,V n,bool bounce) {
    Frame frame(n);
    p=p+n*.105f;
    float near=0,sky=0,warm=0,outer=0;
    int j=0;
    for(V omega:hemisphere) {
        V d=frame.rotate(omega);
        RTCRayHit hit;
        if(!intersect(p,d,hit)) {
            near+=1; sky+=horizon(d); outer+=1;
        } else {
            float t=hit.ray.tfar;
            near+=t/(t+8.42f);
            outer+=t/(t+164.f);
            float glow=faces[hit.hit.primID].glow;
            // A small part of the upper hemisphere can see a bright
            // window. Mask the back of the window in the wall cavity.
            warm+=glow*(d.y>0.f?1.f:.22f);
            if(bounce && !(j%3)) {
                V normal=V{hit.hit.Ng_x,hit.hit.Ng_y,hit.hit.Ng_z}.unit();
                if(normal.dot(d)>0)normal=normal*(-1.f);
                V pos=p+d*t+normal*.12f;
                V into=Frame(normal).rotate(hemisphere[(j*73+31)%hemisphere.size()]);
                RTCRayHit further;
                if(!intersect(pos,into,further)) sky+=.77f*horizon(into);
                else warm+=.47f*faces[further.hit.primID].glow;
            }
        }
        j++;
    }
    const float inv=1.f/j;
    return {near*inv,sky*inv,warm*inv,outer*inv};
}

float aperture(V p,V n,V centre,float width) {
    V direction=centre-p;
    Frame frame(direction.unit());
    float total=0;
    for(int i=0;i<13;++i) {
        V disk=hemisphere[(i*7)%hemisphere.size()];
        V d=direction+(frame.u*disk.x+frame.v*disk.y)*width;
        const float len=sqrtf(d.dot(d));
        RTCRayHit hit;
        if(!intersect(p+n*.187f,d*(1.f/len),hit,len-.32f))total+=1;
    }
    return total/13.f;
}

unsigned char byte(float x) {
    return (unsigned char)roundf(clamp(x*255.f,0.f,255.f));
}

template<typename T>
void write(const char* file,const vector<T>& array) {
    ofstream out(file,ios::binary);
    out.write(reinterpret_cast<const char*>(array.data()),array.size()*sizeof(T));
    if(!out)throw runtime_error("Could not save transfer data");
}

void prepare(RTCDevice device) {
    scene=rtcNewScene(device);
    auto mesh=rtcNewGeometry(device,RTC_GEOMETRY_TYPE_TRIANGLE);
    rtcSetSharedGeometryBuffer(mesh,RTC_BUFFER_TYPE_VERTEX,0,RTC_FORMAT_FLOAT3,
        vertices.data(),0,sizeof(Vertex),vertices.size());
    rtcSetSharedGeometryBuffer(mesh,RTC_BUFFER_TYPE_INDEX,0,RTC_FORMAT_UINT3,
        faces.data(),0,sizeof(Face),faces.size());
    rtcCommitGeometry(mesh);
    rtcAttachGeometry(scene,mesh);
    rtcReleaseGeometry(mesh);
    rtcCommitScene(scene);
    if(rtcGetDeviceError(device)!=RTC_ERROR_NONE)throw runtime_error("Invalid acceleration structure");
}

// Shoot wind-driven precipitation upwind, then advect the moisture
// down the wall. A drip that reaches a projecting cornice falls clear
// of the lower course. Sampling the nearest solid surface above each
// point keeps sheltered stone dry. Bed joints slow capillary drying.
float wetness(V p,V n,Transfer light) {
    if(n.y>.998f||p.y>2160.f)return .08f;
    const V wind={-.271f,-.439f,1.f};
    const float free=max(.0f,n.dot(wind.unit()));
    float open=0.f;
    V start=p+n*.17f;
    for(int i=0;i<12;i++) {
        V spread=hemisphere[(i*11+23)%hemisphere.size()];
        V size=V{wind.x+.38f*spread.x,wind.y+.35f*spread.y,wind.z}.unit();
        RTCRayHit hit;
        if(!intersect(start,size,hit))open+=1.f/12.f;
    }
    // Estimate run-on from the next bed and bulk runoff on long,
    // flat returns. Both use absolute coordinates across mesh joins.
    float u=p.x+.143f*p.y+1.35f*sinf(.017f*p.z+.031f*p.x);
    float line=sinf(.196f*u+.33f*sinf(.033f*u))+.63f*sinf(.466f*u)+
        .21f*sinf(1.86f*u+.24f*p.z);
    float vein=clamp((line-.17f)*.71f,0.f,1.f);
    float back=1.f-abs(n.z);
    float splash=clamp((-94.-p.z)/62.,0.,1.);
    float run=0.f;
    if(back>.144f) {
        V slope=V{n.x*.006f,n.y*.006f,1.f};
        RTCRayHit cover;
        if(!intersect(start,slope,cover,194.f))run=.87f;
        else run=.76f*clamp(cover.ray.tfar/78.f,.0f,1.f);
    }
    float uptake=clamp(.17f*(1.f-light.close)+.71f*open*free+
                    back*(.12f+.36f*vein)*run+.52f*splash,0.f,1.f);
    float dry=clamp(.11f+.45f*light.sky+.25f*light.amber,0.f,.91f);
    return clamp(uptake*(1.f-.75f*dry)+.076f*vein,.0f,1.f);
}

void bake() {
    values.resize(vertices.size());
    parallel(vertices.size(),[](size_t i) {
        auto [p,n]=vertices[i];
        values[i]=incoming(p,n.unit(),true);
    });
    // Diffuse only between vertices of the same connected face.
    // Do not leak light between adjacent stones or across the frame.
    vector<Transfer> smooth(vertices.size());
    vector<unsigned> weight(vertices.size());
    for(auto f:faces) {
        unsigned ids[]={f.a,f.b,f.c};
        for(auto i:ids) for(auto j:ids) if(i!=j) {
            if(vertices[i].n.dot(vertices[j].n)<.27f)continue;
            Transfer& v=smooth[i];
            const Transfer& q=values[j];
            v.close+=q.close;v.sky+=q.sky;v.amber+=q.amber;v.reach+=q.reach;
            weight[i]++;
        }
    }
    for(size_t i=0;i<vertices.size();++i) {
        if(!weight[i])continue;
        const float k=.31f/weight[i];
        Transfer& v=values[i];
        auto q=smooth[i];
        v={.69f*v.close+k*q.close,.69f*v.sky+k*q.sky,.69f*v.amber+k*q.amber,.69f*v.reach+k*q.reach};
    }
}

// Nearer than the UE projection, sample both sides of the arcade with
// the statues, step, soffit, door and projecting choir all in the BVH.
void portico(istream& file,const char* path) {
    vector<Vertex> porch;
    read(file,porch);
    vector<Sample> traced(2*porch.size());
    parallel(traced.size(),[&](size_t i){
        auto [p,n]=porch[i%porch.size()];
        float s=i>=porch.size()?-1.f:1.f;
        p.x*=s;
        n.x*=s;
        if(n.dot(p)>0)n=n*(-1.f);
        n=n.unit();
        Transfer result=incoming(p,n,true);
        float cover=0;
        for(int j=1;j<24;j+=2) {
            V q=hemisphere[j*17%hemisphere.size()];
            V d=V{-.871f+.227f*q.x,-.663f+.317f*q.y,1.03f+.125f*q.z}.unit();
            RTCRayHit hit;
            if(!intersect(p+n*.19f,d,hit))cover+=1;
        }
        float warm=aperture(p,n,{158.f*s,861.f,-88.f},10.4f);
        float candle=aperture(p,n,{196.f*s,831.f,-105.f},12.8f);
        traced[i]={byte(.68f*result.close+.32f*result.reach),byte(warm),byte(candle),
                   byte(.71f*cover/12.f+.29f*min(1.f,1.77f*result.sky))};
    });
    write(path,traced);
}
} // namespace

int main(int argc,char** argv) {
    if(argc!=5)return 2;
    ifstream f(argv[1],ios::binary);
    read(f,vertices);
    read(f,faces);
    int samples=clamp(atoi(argv[4]),32,1024);
    printf("%zu vertices %zu triangles %d directions\n",vertices.size(),faces.size(),samples);
    fflush(stdout);
    for(int i=0;i<samples;i++){
        float r=sqrtf((i+.5f)/samples);
        hemisphere.push_back({r*cosf(i*golden),r*sinf(i*golden),sqrtf(1.f-r*r)});
    }
    RTCDevice device=rtcNewDevice("threads=6");
    if(!device)throw runtime_error("Could not start Embree");
    prepare(device);
    bake();
    write(argv[2],values);
    vector<float> weather(vertices.size());
    parallel(vertices.size(),[&](size_t i) {
        weather[i]=wetness(vertices[i].p,vertices[i].n.unit(),values[i]);
    });
    auto filename=string(argv[2])+".water";
    write(filename.c_str(),weather);
    portico(f,argv[3]);
    rtcReleaseScene(scene);
    rtcReleaseDevice(device);
    return 0;
}
