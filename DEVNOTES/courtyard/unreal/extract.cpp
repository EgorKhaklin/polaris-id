// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Stream any interval of the master as ordinary, double precision PLY.
// Coordinates are local to the first triangle, in centimetres. The
// origin in the PLY comments places the sample back in the west front.
#include "crystals.h"

using namespace finish;

int main(int argc,char** argv) try {
    if(argc!=6) {
        cerr<<"extract West.pdmm West.grit first_parent parent_count sample.ply\n";
        return 1;
    }
    static_assert(sizeof(D)==24);
    Master g;
    ifstream bytes(argv[1],ios::binary);
    g.read(bytes);
    Film film=finish::read(argv[2],g);
    Atlas verify(film);
    Count first=stoull(argv[3]),count=stoull(argv[4]);
    if(first>=g.head.triangles||count>g.head.triangles-first||!count||
       count*vertices>numeric_limits<int32_t>::max())
        throw runtime_error("Interval outside master or PLY index range. Export in tiles.");
    ofstream out(argv[5],ios::binary);
    if(!out)throw runtime_error("No output file");
    Count base=0,n=0;
    vector<Byte> map;
    Surface s;
    D origin;
    for(unsigned i=0;i<g.patches.size()&&n<count;i++) {
        const auto& p=g.patches[i];
        if(base+p.rate.triangles()<=first){base+=p.rate.triangles();continue;}
        bytes.seekg(g.bytes()+g.offset[i]);
        map.resize(p.rate.size());take(bytes,map.data(),map.size());
        s.decode(g,p,map.data());
        topology(p.rate,[&](unsigned a,unsigned b,unsigned c) {
            Count serial=base++;
            if(serial<first||n==count)return;
            Instance q(s.xyz[a],s.xyz[b],s.xyz[c],serial,p.face.mat>>16);
            if(!n) {
                origin=s.origin+q.a;
                out<<"ply\nformat binary_little_endian 1.0\ncomment units cm\n"
                   <<"comment origin "<<setprecision(17)<<origin.x<<' '<<origin.y<<' '<<origin.z
                   <<"\ncomment first_parent "<<first<<"\nelement vertex "<<count*vertices
                   <<"\nproperty double x\nproperty double y\nproperty double z\nelement face "
                   <<count*facets<<"\nproperty list uchar int vertex_indices\nend_header\n";
            }
            D point[vertices];
            for(int j=0;j<vertices;j++)point[j]=(s.origin-origin)+q.point(film.node[j]);
            put(out,point,vertices);
            ++n;
        });
    }
    if(n!=count)throw runtime_error("Incomplete export");
    Byte tri=3;
    for(uint32_t j=0;j<n;j++)for(auto [a,b,c]:film.index) {
        uint32_t x=j*vertices;
        Index t={x+a,x+b,x+c};
        put(out,&tri,1);put(out,&t,1);
    }
    out.close();
    if(!out)throw runtime_error("Could not save PLY");
    cout<<"Saved "<<n*vertices<<" vertices and "<<n*facets<<" triangles"<<endl;
    return 0;
} catch(const exception& e) {cerr<<e.what()<<'\n';return 2;}
