// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Stream a displaced triangle mesh without materialising all its indices.
// The vertices of matching edges are sampled in ascending control-point
// order. A triangular inner lattice is stitched to three independent
// edge lengths, so changing the interior rate never creates a T-junction.
#pragma once
#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <exception>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <numeric>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace std;
using Byte = uint8_t;
using Count = uint64_t;
struct V {
    float x,y,z;
    V operator+(V b) const {return {x+b.x,y+b.y,z+b.z};}
    V operator-(V b) const {return {x-b.x,y-b.y,z-b.z};}
    V operator*(float s) const {return {x*s,y*s,z*s};}
    V cross(V b) const {return {y*b.z-b.y*z,z*b.x-b.z*x,x*b.y-b.x*y};}
    float dot(V b) const {return x*b.x+y*b.y+z*b.z;}
    float length() const {return sqrtf(dot(*this));}
    V unit() const {return *this*(1.f/max(1.e-8f,length()));}
};
struct Control {V p,n;float gain;};
struct Face {uint32_t v[3],mat,src;};
struct Rate {
    uint16_t edge[3],m;
    unsigned rim() const {return unsigned(edge[0])+edge[1]+edge[2];}
    unsigned size() const {return rim()+(m+1u)*(m+2u)/2u;}
    unsigned triangles() const {return rim()+m*(m+3u);}
};
struct Patch {Face face; Rate rate;};
struct Header {
    char tag[8]={'P','D','M','M','0','0','0','1'};
    Count points=0,patches=0,triangles=0,samples=0;
};
static_assert(sizeof(Control)==28 && sizeof(Face)==20 && sizeof(Patch)==28 && sizeof(Header)==40);

template<typename T> void take(istream& f,T* v,Count n) {
    f.read(reinterpret_cast<char*>(v),sizeof(T)*n);
    if(!f)throw runtime_error("Truncated geometry");
}
template<typename T> void put(ostream& f,const T* v,Count n) {
    f.write(reinterpret_cast<const char*>(v),sizeof(T)*n);
    if(!f)throw runtime_error("Could not write geometry");
}
template<typename F> void parallel(unsigned n,F fn) {
    atomic<unsigned> next{};
    vector<thread> pool;
    unsigned count=clamp(thread::hardware_concurrency(),1u,7u);
    for(unsigned i=0;i<count;i++)pool.emplace_back([&] {
        for(;;) {
            unsigned k=next.fetch_add(32,memory_order_relaxed);
            if(k>=n)return;
            for(unsigned j=k;j<min(k+32,n);j++)fn(j);
        }
    });
    for(auto& t:pool)t.join();
}
struct Master {
    Header head;
    vector<Control> controls;
    vector<Patch> patches;
    vector<Count> offset;
    Count bytes() const {return sizeof(Header)+sizeof(Control)*head.points+sizeof(Patch)*head.patches;}
    void prepare() {
        if(controls.empty()||patches.empty())throw runtime_error("Empty source");
        Count f=0,n=0;
        offset.clear();
        for(auto& p:patches) {
            for(int i=0;i<3;i++)
                if(p.face.v[i]>=controls.size()||!p.rate.edge[i]||p.rate.edge[i]>2048)
                    throw runtime_error("Invalid control or edge");
            if(p.rate.m>2048)throw runtime_error("Invalid sampling rate");
            offset.push_back(n); n+=p.rate.size(); f+=p.rate.triangles();
        }
        offset.push_back(n);
        head={};head.points=controls.size();head.patches=patches.size();
        head.triangles=f;head.samples=n;
    }
    void read(istream& f) {
        Header h;
        take(f,&h,1);
        if(memcmp(h.tag,head.tag,8)||h.points>30000000||h.patches>30000000)
            throw runtime_error("Invalid master");
        controls.resize(h.points);patches.resize(h.patches);
        take(f,controls.data(),h.points); take(f,patches.data(),h.patches);
        prepare();
        if(memcmp(&h,&head,sizeof(h)))throw runtime_error("Header disagrees with topology");
        f.seekg(0,ios::end);
        if(Count(f.tellg())!=bytes()+head.samples)throw runtime_error("Incorrect file length");
        f.seekg(bytes());
    }
    void load(const string& input) {
        ifstream f(input,ios::binary);
        if(!f)throw runtime_error("Missing moulds");
        controls.reserve(4000000);patches.reserve(7300000);
        while(f.peek()!=EOF) {
            uint32_t n,m;take(f,&n,1);take(f,&m,1);
            if(n>2000000||m>3000000)throw runtime_error("Invalid section");
            size_t start=controls.size(); controls.resize(start+n);
            take(f,controls.data()+start,n);
            vector<Face> block(m);take(f,block.data(),m);
            for(auto face:block)patches.push_back({face,{}});
        }
    }
    void tiles(istream* input,ostream* output,auto fn) {
        vector<Byte> data;
        Count size=0,progress=0;
        for(unsigned a=0,b=0;a<patches.size();a=b) {
            while(b<patches.size()&&offset[b]-offset[a]<16u*1024u*1024u)b++;
            data.resize(offset[b]-offset[a]);
            if(input)take(*input,data.data(),data.size());
            parallel(b-a,[&](unsigned k) {fn(a+k,data.data()+(offset[a+k]-offset[a]));});
            if(output)put(*output,data.data(),data.size());
            for(unsigned i=a;i<b;i++)size+=patches[i].rate.triangles();
            if(size*10/head.triangles>progress) {
                progress=size*10/head.triangles;
                cout<<progress*10<<"%  "<<size<<" triangles and "<<offset[b]<<" samples"<<endl;
            }
        }
    }
};


// Local sampling density follows projected size from the bend and
// the portal, lithology and surface area. Both sides of each edge
// derive the same even rate entirely from its two endpoints.
float priority(V p) {
    float near=max(0.f,1.f-(abs(p.x)*.000673f+abs(p.z-67.f)*.00071f+
                              abs(p.y-781.f)*.00096f));
    float front=max(0.f,1.f-(max(0.f,p.y-1115.f)*.00025f+
                            max(0.f,p.z-2842.f)*.00025f));
    return .168f+.832f*front+2.61f*near;
}
unsigned segments(V a,V b) {
    float r=priority((a+b)*.5f)*.72f+.44f;
    return 2*min(384,max(1,int(.37f*(b-a).length()*r+.61f)));
}
void budget(Master& geom,Count target) {
    auto& patches=geom.patches;
    auto& control=geom.controls;
    vector<float> density(patches.size());
    parallel(patches.size(),[&](unsigned i) {
        auto& [face,rate]=patches[i];
        V a=control[face.v[0]].p,b=control[face.v[1]].p,c=control[face.v[2]].p;
        rate={{uint16_t(segments(a,b)),uint16_t(segments(b,c)),uint16_t(segments(c,a))},0};
        static constexpr float gain[]={0.f,1.f,.91f,.72f,1.164f,1.472f,.41f,.182f};
        V p=(a+b+c)*(1.f/3.f),d=(b-a).cross(c-a);
        float area=.5f*d.length();
        // Give the tracery and carved detail a floor without spending
        // the same number of facets on a hidden mortar core.
        float sight=.56f+.44f*abs(d.unit().dot((p-V{-445.f,-2431.f,233.f}).unit()));
        float w=gain[face.mat>>16]*priority(p)*sight;
        density[i]=w*sqrtf(area);
    });
    Count rim=0;
    for(auto& p:patches)rim+=p.rate.rim();
    if(target%2||target<rim+1000)throw runtime_error("Budget below minimum topology or odd");
    auto rate=[](float k) {return uint16_t(min(896.f,k+.5f));};
    auto sum=[&](float k) {
        Count n=rim;
        for(float d:density) {
            unsigned m=rate(k*d);
            n+=m*(m+3);
        }
        return n;
    };
    float low=0,high=2048;
    if(sum(high)<target)throw runtime_error("Budget exceeds tile cap");
    for(int i=0;i<41;i++) {
        float middle=(low+high)*.5f;
        if(sum(middle)>target-14)high=middle;
        else low=middle;
    }
    Count left=target-sum(low);
    for(unsigned i=0;i<patches.size();i++)patches[i].rate.m=rate(low*density[i]);
    // Every extra interior row costs an even number of triangles.
    // Prefer patches just below their next sampling threshold.
    for(unsigned i=0;i<patches.size()&&left>18;i++) {
        auto& m=patches[i].rate.m;
        unsigned delta=2*m+4;
        if(m<896&&delta<=left-8&&density[i]*low>m+.415f) {
            m++; left-=delta;
        }
    }
    for(auto& p:patches) {
        if(!left)break;
        auto& m=p.rate.m;
        if((left%4==2&&m==1)||(left%4==0&&m==0)) {
            left-=2*m+4;
            ++m;
        }
    }
    if(left)throw runtime_error("Unallocated microfacets");
    geom.prepare();
    if(geom.head.triangles!=target)throw runtime_error("Budget mismatch");
    cout<<geom.head.points<<" controls  "<<geom.head.patches<<" patches  "
        <<geom.head.triangles<<" facets  "<<geom.head.samples<<" samples  "<<rim<<" boundary segments"<<endl;
}

// Scan on two oblique planes. Mineral bedding and short cross-grain
// flaking have different scales and no texture repeat on a world axis.
struct Mineral {
    vector<Byte> data;
    explicit Mineral(const string& path) : data(4096*4096) {
        ifstream file(path,ios::binary); take(file,data.data(),data.size());
        if(file.peek()!=EOF)throw runtime_error("Expected 4096x4096 capture");
    }
    float at(float u,float v)const {
        float a=floorf(u),b=floorf(v);
        unsigned x=int(a)&4095,y=int(b)&4095,z=(x+1)&4095,k=(y+1)&4095;
        float du=u-a,dv=v-b;
        auto level=[&](unsigned j) {
            const Byte* p=data.data()+4096*j;
            return p[x]+du*float(int(p[z])-int(p[x]));
        };
        float s=level(y);
        return s+(level(k)-s)*dv;
    }
    Byte height(V p)const {
        float x=p.x+.3973f*p.y+.0417f*p.z;
        float y=p.z-.2835f*p.y+.0109f*p.x;
        float u=at(7.887f*x,8.019f*y);
        float v=at(21.791f*(p.y-.761f*p.z),22.43f*(x+.218f*p.z));
        float w=at(43.22f*y+19.334f*x,13.457f*p.y-33.131f*x);
        return Byte(clamp(1.246f*u+.607f*v+.288f*w-144.43f,.0f,255.f));
    }
};

// Displacement is measured in the smooth displacement frame. Compute
// an edge point from its lower ID on *both* sides, even after mirroring.
template<class F>
void points(const Master& g,const Patch& patch,F fn) {
    auto& [face,r]=patch;
    const Control* vs[3];
    for(int j=0;j<3;j++)vs[j]=&g.controls[face.v[j]];
    unsigned cursor=0;
    for(unsigned i=0;i<3;i++) {
        unsigned j=(i+1)%3,e=r.edge[i];
        bool rev=face.v[i]>face.v[j];
        const auto& a=*vs[rev?j:i]; const auto& b=*vs[rev?i:j];
        fn(cursor++,vs[i]->p,vs[i]->n,vs[i]->gain);
        for(unsigned k=1;k<e;k++) {
            float f=float(rev?e-k:k)/float(e);
            fn(cursor++,a.p+(b.p-a.p)*f,a.n+(b.n-a.n)*f,a.gain+(b.gain-a.gain)*f);
        }
    }
    const auto& a=*vs[0]; const auto& b=*vs[1]; const auto& c=*vs[2];
    const float scale=1.f/(r.m+3);
    for(unsigned j=0;j<=unsigned(r.m);j++) {
        float v=(j+1)*scale;
        V p=a.p+(c.p-a.p)*v;
        V n=a.n+(c.n-a.n)*v;
        float h=a.gain+(c.gain-a.gain)*v;
        for(unsigned i=0;i+j<=unsigned(r.m);i++) {
            float u=(i+1)*scale;
            fn(cursor++,p+(b.p-a.p)*u,n+(b.n-a.n)*u,h+(b.gain-a.gain)*u);
        }
    }
}

void bake(const string& input,const string& map,const string& output,Count target) {
    Master g;
    g.load(input);
    budget(g,target);
    Mineral rock(map);
    ofstream out(output,ios::binary);
    put(out,&g.head,1);
    put(out,g.controls.data(),g.head.points);
    put(out,g.patches.data(),g.head.patches);
    g.tiles(nullptr,&out,[&](unsigned i,Byte* height) {
        points(g,g.patches[i],[&](unsigned k,V p,V,float) {
            height[k]=rock.height(p);
        });
    });
    out.close();
    if(!out)throw runtime_error("Could not finish master");
}


// Edge order is AB, BC, CA. Interior rows run parallel to AB. Each
// zipper emits exactly E+m faces, including the m=0 triangular fan.
template<class F> void topology(const Rate& r,F emit) {
    unsigned first=0,m=r.m,rim=r.rim();
    auto row=[&](unsigned j){return rim+j*(2*m+3-j)/2;};
    for(int s=0;s<3;s++) {
        unsigned i=0,j=0,e=r.edge[s];
        auto inner=[&](unsigned k) {
            return s==0?rim+k:s==1?row(k)+m-k:row(m-k);
        };
        while(i<e||j<m) {
            unsigned a=first+i;
            if(a==rim)a=0;
            unsigned b=inner(j);
            if(j==m||(i<e&&(i+1)*m<=(j+1)*e)) {
                unsigned next=first+(++i);
                emit(a,next==rim?0:next,b);
            } else emit(a,inner(++j),b);
        }
        first+=e;
    }
    for(unsigned j=0;j<m;j++) {
        unsigned a=row(j),b=row(j+1);
        for(unsigned i=0;i<m-j;i++) {
            emit(a+i,a+i+1,b+i);
            if(i+1<m-j)emit(a+i+1,b+i+1,b+i);
        }
    }
}

// A patch at a buttress return can span metres and end in a tip
// only microns across. Float32 controls are exact inputs. Recover
// local differences and individual positions in double precision.
struct D {
    double x=0,y=0,z=0;
    D()=default;
    D(V p):x(p.x),y(p.y),z(p.z){}
    D(double a,double b,double c):x(a),y(b),z(c){}
    D operator+(D b)const{return {x+b.x,y+b.y,z+b.z};}
    D operator-(D b)const{return {x-b.x,y-b.y,z-b.z};}
    D operator*(double f)const{return {x*f,y*f,z*f};}
    D cross(D b)const{return {y*b.z-z*b.y,z*b.x-x*b.z,x*b.y-y*b.x};}
    double dot(D b)const{return x*b.x+y*b.y+z*b.z;}
    double length()const{return sqrt(dot(*this));}
};
struct Surface {
    D origin,normal;
    double projected;
    vector<D> xyz;
    // Reconstruct entirely in the local face frame. Hold shared
    // edges to the measured outline. Use their sampled heights to
    // remove the low-frequency offset, then displace the interior
    // along the face normal only. Thus even a thin chip does not fold
    // over its neighbour at a hard crease.
    void decode(const Master& g,const Patch& patch,const Byte* height) {
        const auto& [face,r]=patch;
        auto& a=g.controls[face.v[0]];
        auto& b=g.controls[face.v[1]];
        auto& c=g.controls[face.v[2]];
        origin=a.p;
        D u=D(b.p)-D(a.p),v=D(c.p)-D(a.p);
        D n=u.cross(v);
        projected=n.length();
        normal=n*(1./projected);
        xyz.resize(r.size());
        D lengths={(D(b.p)-D(c.p)).length(),v.length(),u.length()};
        D altitude={projected/lengths.x,projected/lengths.y,projected/lengths.z};
        unsigned cursor=0,m=r.m;
        D base[3]={{0,0,0},u,v};
        double low=0;
        for(int s=0;s<3;s++) {
            unsigned e=r.edge[s];
            D p=base[s],q=base[(s+1)%3];
            for(unsigned i=0;i<e;i++) {
                low+=height[cursor];
                xyz[cursor++]=p+(q-p)*(double(i)/e);
            }
        }
        low=low/double(cursor)*.637f+128.*.363f;
        const double scale=1./(m+3);
        for(unsigned j=0;j<=m;j++) {
            double w=(j+1)*scale;
            for(unsigned i=0;i+j<=m;i++) {
                double t=(i+1)*scale,d=(m+1-i-j)*scale;
                double cap=min(min(t*altitude.y,w*altitude.z),d*altitude.x);
                double amount=min(cap*.417f,d*a.gain+t*b.gain+w*c.gain);
                double h=amount*(double(height[cursor])-low)*(1./128.);
                xyz[cursor++]=u*t+v*w+normal*h;
            }
        }
    }
};

// Per-triangle measurements for the lower resolution UE shading
// mesh. Surface area ratio measures creasing, the directional terms
// integrate self-masking and the off-axis response to the moon.
struct Metric {float area,occlusion,scatter,key;};
struct Edge {uint64_t label,hash;};
struct Result {Count count=0,fold=0,flat=0,error=0; double area=0,projected=0;};
void verify(const string& path,const string& dest) {
    Master g;ifstream file(path,ios::binary);
    g.read(file);
    vector<Metric> filtered(g.patches.size());
    vector<Edge> edges(3*g.patches.size());
    vector<Result> checked(g.patches.size());
    g.tiles(&file,nullptr,[&](unsigned i,const Byte* h) {
        const auto& p=g.patches[i];
        auto& r=checked[i];
        thread_local Surface s;
        s.decode(g,p,h);
        unsigned base=0;
        for(int k=0;k<3;k++) {
            unsigned a=p.face.v[k],b=p.face.v[(k+1)%3],steps=p.rate.edge[k];
            uint64_t digest=steps;
            for(unsigned j=0;j<=steps;j++) {
                unsigned l=base+(a<b?j:steps-j);
                digest=(digest^(h[l==p.rate.rim()?0:l]+1u))*1099511628211ULL;
            }
            edges[3*i+k]={(Count(min(a,b))<<32)+max(a,b),digest};
            base+=steps;
        }
        double loss=0,gloss=0,diffuse=0;
        const D moon={-.856f,-.271f,.44f};
        topology(p.rate,[&](unsigned a,unsigned b,unsigned c) {
            r.count++;
            if(max(max(a,b),c)>=s.xyz.size()) {r.error++;return;}
            D v=(s.xyz[b]-s.xyz[a]).cross(s.xyz[c]-s.xyz[a]);
            double length=v.length(),d=s.normal.dot(v);
            if(!isfinite(length)||!isfinite(d)) {r.error++;return;}
            if(!(length>0.f))r.flat++;
            if(d<0.f)r.fold++;
            r.area+=length;
            r.projected+=d;
            double cosine=clamp(d/max(1.e-30,length),0.,1.);
            loss+=d*(1.f-cosine);
            gloss+=d*(1.f-cosine*cosine);
            diffuse+=abs(moon.dot(v));
        });
        double inv=1./s.projected;
        filtered[i]={float(r.area*inv),float(loss*inv),float(gloss*inv),float(diffuse*inv)};
        if(r.count!=p.rate.triangles()||abs(r.projected-s.projected)>max(.0002,.00051*s.projected))r.error++;
    });
    Result tot;
    for(auto& r:checked) {
        tot.count+=r.count;tot.fold+=r.fold;tot.flat+=r.flat;tot.error+=r.error;
        tot.area+=r.area;tot.projected+=r.projected;
    }
    sort(edges.begin(),edges.end(),[](const Edge& a,const Edge& b){return a.label<b.label;});
    Count seams=0,mismatch=0;
    for(unsigned i=1;i<edges.size();i++)if(edges[i].label==edges[i-1].label) {
        seams++;
        mismatch+=edges[i].hash!=edges[i-1].hash;
    }
    cout<<setprecision(12)<<"Decoded "<<tot.count<<" triangles. Flat "<<tot.flat<<" folded "<<tot.fold
        <<" invalid "<<tot.error<<"\nChecked "<<seams<<" shared edges. Mismatches "<<mismatch
        <<"\nControl area "<<tot.projected*.00005<<" m2. Displaced area "<<tot.area*.00005<<" m2"<<endl;
    if(tot.error||tot.count!=g.head.triangles||tot.flat||tot.fold||mismatch)
        throw runtime_error("Invalid topology or mismatched sample seam");
    ofstream out(dest,ios::binary);
    for(unsigned i=0;i<g.patches.size();i++) {
        put(out,&g.patches[i].face.src,1);put(out,&filtered[i],1);
    }
}
