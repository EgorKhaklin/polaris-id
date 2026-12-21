// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Trace the solved coat, cape and cowl together. Bake the two hemispheres
// of diffuse visibility, not the lighting. The weather and the candles
// can still change colour and intensity under the folds.
#include "cloth.h"
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <numeric>
#include <stdexcept>
#include <string>
#include <vector>
namespace {
template<class T> T read(std::istream& in) {
    T x;
    if (!in.read(reinterpret_cast<char*>(&x),sizeof(x))) throw std::runtime_error("Incomplete garment");
    return x;
}
struct Panel {
    std::string name;
    std::ifstream in;
    int cols,rows,samples,rate;
    float unit;
    std::vector<Vec> points;
    std::vector<uint8_t> cache;
    explicit Panel(const char *file) : name(file),in(name,std::ios::binary),
        cols(read<uint16_t>(in)), rows(read<uint16_t>(in)),samples(read<uint16_t>(in)),rate(read<uint16_t>(in)) {
        if (cols<3||cols>256||rows<3||rows>256||samples<2||samples>800||(rate&255)!=30||(rate>>8)>7)
            throw std::runtime_error("Bad garment dimensions");
        unit=rate>255?1.f/(1<<(rate>>8)):1.f/16;
        points.resize(cols*rows);
    }
    void advance(int i) {
        for (Vec& p:points) for (float *axis:{&p.x,&p.y,&p.z}) {
            int d=i?read<int8_t>(in):-128;
            *axis=d==-128?read<int16_t>(in)*unit:*axis+d*unit;
        }
    }
    void save(const std::string& out) {
        if (in.peek()!=EOF) throw std::runtime_error("Use the original outputs of the cloth solver");
        in.clear();
        in.seekg(0);
        std::ofstream file(out+"/"+name,std::ios::binary);
        file<<in.rdbuf();
        file.write(reinterpret_cast<const char*>(cache.data()),cache.size());
        file.close();
        if (!file) throw std::runtime_error("Garment write failed");
    }
};
struct Ray {
    Vec p,d,inv;
    static float inverse(float a) {return std::abs(a)>1.e-8f?1.f/a:1.e8f;}
    Ray(Vec p,Vec d) : p(p),d(d),inv{inverse(d.x),inverse(d.y),inverse(d.z)} {}
};
struct Bounds {
    Vec lo{1000,1000,1000},hi{-1000,-1000,-1000};
    void include(Vec p) {
        lo={std::min(p.x,lo.x),std::min(p.y,lo.y),std::min(p.z,lo.z)};
        hi={std::max(p.x,hi.x),std::max(p.y,hi.y),std::max(p.z,hi.z)};
    }
    bool crosses(const Ray& r,float distance) const {
        Vec a=lo-r.p,b=hi-r.p,v=r.inv;
        float x=a.x*v.x,y=a.y*v.y,z=a.z*v.z,u=b.x*v.x,w=b.y*v.y,t=b.z*v.z;
        float near=std::max(std::max(std::min(x,u),std::min(y,w)),std::max(0.f,std::min(z,t)));
        float far=std::min(std::min(std::max(x,u),std::max(y,w)),std::min(distance,std::max(z,t)));
        return near<=far;
    }
};
struct Triangle {
    Vec p,x,y,centre;
    Triangle(Vec a,Vec b,Vec c) : p(a),x(b-a),y(c-a),centre((a+b+c)*(1.f/3.f)) {}
    void intersect(const Ray& r,float& distance) const {
        Vec h=cross(r.d,y);
        float det=dot(h,x);
        if(std::abs(det)<.000001f)return;
        Vec o=r.p-p;
        float u=dot(o,h)/det;
        if(u<0||u>1)return;
        Vec q=cross(o,x);
        float v=dot(r.d,q)/det;
        if(v<0||u+v>1)return;
        float t=dot(y,q)/det;
        if(t>.023f && t<distance)distance=t;
    }
};
struct Tree {
    struct Node {Bounds box;int begin,end,left=-1,right=-1;};
    std::vector<Triangle> faces;
    std::vector<Node> nodes;
    void insert(const Panel& p) {
        for(int j=0;j+1<p.rows;j++)for(int i=0;i<p.cols;i++) {
            int a=j*p.cols+i,b=j*p.cols+(i+1)%p.cols;
            faces.emplace_back(p.points[a],p.points[a+p.cols],p.points[b]);
            faces.emplace_back(p.points[b],p.points[a+p.cols],p.points[b+p.cols]);
        }
    }
    int split(int begin,int end) {
        Bounds box;
        for(int i=begin;i<end;i++) {
            const auto& f=faces[i];
            box.include(f.p);box.include(f.p+f.x);box.include(f.p+f.y);
        }
        int k=int(nodes.size());
        nodes.push_back({box,begin,end});
        if(end-begin>7) {
            Vec s=box.hi-box.lo;
            int mid=(begin+end)/2;
            std::nth_element(faces.begin()+begin,faces.begin()+mid,faces.begin()+end,
                [s](const Triangle& a,const Triangle& b) {
                    Vec d=a.centre-b.centre;
                    return (s.x>s.y && s.x>s.z?d.x:s.y>s.z?d.y:d.z)<0;
                });
            nodes[k].left=split(begin,mid);
            nodes[k].right=split(mid,end);
        }
        return k;
    }
    void trace(const Ray& r,float& distance,int k=0) const {
        const auto& node=nodes[k];
        if(!node.box.crosses(r,distance)) return;
        if(node.left<0) {
            for(int i=node.begin;i<node.end;i++)faces[i].intersect(r,distance);
        } else {
            trace(r,distance,node.left);
            trace(r,distance,node.right);
        }
    }
};
const auto sky=[] {
    std::array<Vec,96> axes;
    for(int j=0;j<int(axes.size());j++) {
        float v=2.f*(j+.5f)/axes.size()-1,r=std::sqrt(1-v*v),a=j*2.39996323f;
        axes[j]={std::cos(a)*r,v,std::sin(a)*r};
    }
    return axes;
}();
void exposure(Panel& p,const Tree& tree) {
    const auto& pos=p.points;
    for(int j=0;j<p.rows;j++)for(int i=0;i<p.cols;i++) {
        int a=j*p.cols+i;
        Vec warp=pos[j+1<p.rows?a+p.cols:a]-pos[j?a-p.cols:a];
        Vec weft=pos[j*p.cols+(i+1)%p.cols]-pos[j*p.cols+(i+p.cols-1)%p.cols];
        Vec n=unit(cross(warp,weft));
        Vec o=pos[a]+n*.112f;
        float openTop=.27f,openBase=.27f,top=.27f,base=.27f;
        for(Vec axis:sky) {
            float cosine=dot(n,axis);
            if(cosine<.025f) continue;
            float hit=24;
            tree.trace({o,axis},hit);
            float clear=1.f-std::pow(std::max(0.f,1.f-hit/24.f),2.f);
            float upper=cosine*(1.f-axis.y),lower=cosine*(1.f+axis.y);
            openTop+=clear*upper;top+=upper;
            openBase+=clear*lower;base+=lower;
        }
        p.cache.push_back((int(std::round(15*openTop/top))<<4)|int(std::round(15*openBase/base)));
    }
}
}
int main(int argc,char** argv) {
    if(argc!=2 || std::string(argv[1])==".") throw std::runtime_error("Pass a separate output directory");
    std::array<Panel,3> panels{Panel("mantle.bin"),Panel("cowl.bin"),Panel("cape.bin")};
    Tree tree;
    for(int i=0;i<panels[0].samples;i++) {
        for(auto& p:panels) {
            if (p.samples!=panels[0].samples) throw std::runtime_error("Inconsistent frame count");
            p.advance(i);
        }
        if (i%2)continue;
        tree.faces.clear();tree.nodes.clear();
        for(auto& p:panels)tree.insert(p);
        tree.split(0,int(tree.faces.size()));
        for(auto& p:panels)exposure(p,tree);
        if(i%20==0)std::cout<<"Traced "<<tree.faces.size()<<" triangles at frame "<<i<<std::endl;
    }
    for(auto& p:panels) {
        p.save(argv[1]);
        std::cout<<p.name<<" "<<p.cache.size()<<" pairs of visibility samples\n";
    }
}
