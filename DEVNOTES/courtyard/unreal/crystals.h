// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
#pragma once
#include "relief.h"

// One shared index set, 1,000 faces. All sample values are signed
// distances along the *parent triangle's* geometric normal. The edge
// ring stays on that parent, even across a sharp stone/metal seam.
namespace finish {
constexpr Rate rate={{44,44,44},28};
constexpr int vertices=567, facets=1000;
using Weight=array<float,4>;
struct Point {double u,v;Weight h;};
struct Index {uint32_t a,b,c;};
struct Film {
    char tag[8]={'P','G','R','N','0','0','0','1'};
    Count parents=0,sites=0;
    Point node[vertices]={};
    Index index[facets]={};
};
struct Gradient {Weight x,y;};
struct Input {Weight blend, gram;};
struct Output {float area,slope,gloss,valid;};
static_assert(sizeof(Input)==32&&sizeof(Gradient)==32&&sizeof(Output)==16);

uint64_t mix64(uint64_t x) {
    x=(x^(x>>30))*0xbf58476d1ce4e5b9ULL;
    x=(x^(x>>27))*0x94d049bb133111ebULL;
    return x^(x>>31);
}

Film capture(const Master& g,const string& map) {
    Mineral rock(map);
    Film f;
    f.parents=g.head.triangles;
    f.sites=g.head.samples;
    unsigned j=0;
    for(unsigned s=0;s<3;s++)for(unsigned k=0;k<rate.edge[s];k++) {
        double t=double(k)/rate.edge[s];
        f.node[j++]={s==0?t:s==1?1.-t:0.,s==1?t:s==2?1.-t:0.,{}};
    }
    for(unsigned b=0;b<=rate.m;b++)for(unsigned a=0;a+b<=rate.m;a++) {
        unsigned c=rate.m-a-b;
        Weight h{};
        // Four distinct cuts from the non-repeating high-frequency part
        // of the rock capture. Leave the measured lower frequencies on
        // the displacement cage. Small pits interrupt the bedding plane.
        for(int i=0;i<4;i++) {
            float x=124.f+897.37f*i+float(a*3+b)*(1.61f-.319f*i);
            float y=412.f+317.14f*i+float(int(b*3)-int(a))*(.69f+.174f*i);
            float slow=0;
            for(unsigned k=0;k<8;k++) {
                float q=k*.7853981634f;
                slow+=rock.at(x+7.3f*cosf(q),y+7.3f*sinf(q))*.125f;
            }
            float pit=(rock.at(x,y)-slow)*.051f;
            uint64_t seed=mix64(4*j+i+91);
            float chip=(int(seed&255)-124)*.0026f;
            float worn=min(1.f,(min(min(a,b),c)+1.f)*.632f);
            h[i]=worn*clamp(pit+chip,-1.57f,1.29f);
        }
        f.node[j++]={double(a+1)/(rate.m+3),double(b+1)/(rate.m+3),h};
    }
    if(j!=vertices)throw runtime_error("Wrong grain vertex count");
    j=0;
    topology(rate,[&](unsigned a,unsigned b,unsigned c){f.index[j++]={a,b,c};});
    if(j!=facets)throw runtime_error("Wrong grain triangle count");
    return f;
}

Film read(const string& name,const Master& g) {
    Film f;
    ifstream in(name,ios::binary);
    take(in,&f,1);
    if(in.peek()!=EOF||memcmp(f.tag,"PGRN0001",8)||f.parents!=g.head.triangles||f.sites!=g.head.samples)
        throw runtime_error("Mismatched crystal layer");
    return f;
}

// The derivative of a linear facet is constant. Differentiate each
// height field once in local coordinates, before applying the instance
// coefficients and the inverse Gram matrix of its physical footprint.
struct Atlas {
    Gradient gradient[facets];
    float fraction[facets];
    explicit Atlas(const Film& t) {
        double mass=0;
        for(unsigned k=0;k<facets;k++) {
            auto [a,b,c]=t.index[k];
            if(max(max(a,b),c)>=vertices)throw runtime_error("Invalid grain index");
            auto& p=t.node[a];auto& q=t.node[b];auto& r=t.node[c];
            double u=q.u-p.u,v=q.v-p.v,x=r.u-p.u,y=r.v-p.v;
            double det=u*y-x*v;
            if(!(det>0.))throw runtime_error("Overturned grain");
            mass+=det;
            fraction[k]=det;
            for(unsigned i=0;i<4;i++) {
                double m=q.h[i]-p.h[i],n=r.h[i]-p.h[i];
                gradient[k].x[i]=(m*y-n*v)/det;
                gradient[k].y[i]=(n*u-m*x)/det;
            }
        }
        if(abs(mass-1.)>1.e-10)throw runtime_error("Incomplete facet cover");
    }
};

struct Instance {
    D a,u,v,n;
    double area,amplitude;
    Input params;
    Instance(D a,D b,D c,Count serial,unsigned material) : a(a),u(b-a),v(c-a) {
        D cross=u.cross(v);
        double uu=u.dot(u),uv=u.dot(v),vv=v.dot(v);
        double length2=max(max(uu,vv),uu+vv-2*uv);
        area=cross.length();
        n=cross*(1./area);
        // Local altitude, capped at the length scale of the grains.
        // Thin flakes receive proportionally less relief than flat beds.
        constexpr double strength[]={0.,.0037,.0016,.0054,.0027,.0029,.00086,.0027};
        double altitude=area/sqrt(length2);
        amplitude=min(altitude,.89)*strength[material];
        // A distinct grain mix per parent face, stable across all levels
        // of detail and any order of streaming the patches.
        uint64_t h=mix64(serial+0x8ef1c219ba168233ULL);
        for(int j=0;j<4;j++)params.blend[j]=(int((h>>(16*j))&65535)-32768)*(1.f/32768.f);
        double w=amplitude/area;
        w*=w;
        params.gram={float(vv*w),float(-2.*uv*w),float(uu*w),float(area)};
    }
    D point(const Point& p) const {
        double h=0;
        for(unsigned i=0;i<4;i++)h+=double(params.blend[i])*p.h[i];
        return a+u*p.u+v*p.v+n*(h*amplitude);
    }
    Output direct(const Film& m)const {
        // Independent check in 3D, without the differentiated basis.
        D pos[vertices];
        for(int j=0;j<vertices;j++)pos[j]=point(m.node[j])-a;
        double total=0,scatter=0,gloss=0;
        unsigned valid=0;
        for(auto [i,j,k]:m.index) {
            D g=(pos[j]-pos[i]).cross(pos[k]-pos[i]);
            double l=g.length(),q=g.dot(n);
            double mask=clamp(1.-q*q/(l*l),0.,1.);
            total+=l;scatter+=q*mask;gloss+=q/(1.+mask*74.);
            if(l>0.&&q>0.)valid++;
        }
        return {float(total/area),float(scatter/area),float(gloss/area),float(valid)};
    }
};
} // namespace finish
