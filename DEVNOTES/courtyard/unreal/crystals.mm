// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include "crystals.h"
#include <chrono>
#include <functional>
using namespace finish;

namespace {
constexpr unsigned batch=262144;
const char* message(NSError* error) {return error.localizedDescription.UTF8String?:"Metal failed";}
struct Processor {
    id<MTLDevice> dev;
    id<MTLCommandQueue> queue;
    id<MTLComputePipelineState> pipe;
    id<MTLBuffer> kernels,areas,input,output;
    Processor(const char* source,const Atlas& a) {
        dev=MTLCreateSystemDefaultDevice();
        if(!dev)throw runtime_error("No Metal device");
        queue=[dev newCommandQueue];
        NSError* error=nil;
        NSString* code=[NSString stringWithContentsOfFile:[NSString stringWithUTF8String:source]
                           encoding:NSUTF8StringEncoding error:&error];
        if(!code)throw runtime_error(message(error));
        id<MTLLibrary> lib=[dev newLibraryWithSource:code options:nil error:&error];
        if(!lib)throw runtime_error(message(error));
        pipe=[dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"crystals"] error:&error];
        if(!pipe)throw runtime_error(message(error));
        auto mode=MTLResourceStorageModeShared;
        kernels=[dev newBufferWithBytes:a.gradient length:sizeof(a.gradient) options:mode];
        areas=[dev newBufferWithBytes:a.fraction length:sizeof(a.fraction) options:mode];
        input=[dev newBufferWithLength:sizeof(Input)*batch options:mode];
        output=[dev newBufferWithLength:sizeof(Output)*batch options:mode];
        if(!input||!output||!kernels||!areas||!queue)throw runtime_error("Could not allocate stream");
        cout<<"GPU "<<dev.name.UTF8String<<"  "<<pipe.threadExecutionWidth<<" lanes"<<endl;
    }
    double run(const Input* src,Output* out,unsigned length) {
        double elapsed=0;
        for(unsigned p=0;p<length;p+=batch) @autoreleasepool {
            unsigned count=min(batch,length-p);
            memcpy(input.contents,src+p,count*sizeof(Input));
            id<MTLCommandBuffer> job=[queue commandBuffer];
            id<MTLComputeCommandEncoder> pass=[job computeCommandEncoder];
            [pass setComputePipelineState:pipe];
            [pass setBuffer:input offset:0 atIndex:0];
            [pass setBuffer:kernels offset:0 atIndex:1];
            [pass setBuffer:areas offset:0 atIndex:2];
            [pass setBuffer:output offset:0 atIndex:3];
            [pass dispatchThreads:MTLSizeMake(count,1,1) threadsPerThreadgroup:MTLSizeMake(128,1,1)];
            [pass endEncoding];
            [job commit];
            [job waitUntilCompleted];
            if(job.status!=MTLCommandBufferStatusCompleted)throw runtime_error(message(job.error));
            elapsed+=job.GPUEndTime-job.GPUStartTime;
            memcpy(out+p,output.contents,count*sizeof(Output));
        }
        return elapsed;
    }
};

struct Aggregate {
    double base=0,area=0,rough=0,spec=0;
    Count faces=0,err=0,checks=0;
};
void process(const char* shader,const char* master,const char* source,const char* file,
             const char* result,Count limit) {
    const auto begin=chrono::steady_clock::now();
    Master g;
    ifstream stream(master,ios::binary);
    g.read(stream);
    Film detail=capture(g,source);
    ofstream save(file,ios::binary);put(save,&detail,1);save.close();
    if(!save)throw runtime_error("Failed saving crystal layer");
    detail=finish::read(file,g);
    Atlas atlas(detail);
    Processor gpu(shader,atlas);
    vector<Count> start(g.patches.size()+1);
    for(unsigned i=0;i<g.patches.size();i++)start[i+1]=start[i]+g.patches[i].rate.triangles();
    vector<Byte> heights;
    vector<Input> data;
    vector<Output> integrated,check;
    vector<Aggregate> values;
    ofstream measures(result,ios::binary);
    Aggregate sums;
    double gpuSecs=0;
    Count count=limit?min(limit,start.back()):start.back();
    unsigned marker=0;
    cout<<setprecision(11);
    for(unsigned a=0,b=0;a<g.patches.size()&&start[a]<count;a=b) {
        while(b<g.patches.size()&&start[b]-start[a]<2*1024*1024&&start[b]<count)b++;
        size_t rows=start[b]-start[a];
        data.resize(rows);integrated.resize(rows);
        check.assign(b-a,Output{});
        values.assign(b-a,Aggregate{});
        heights.resize(g.offset[b]-g.offset[a]);
        take(stream,heights.data(),heights.size());
        parallel(b-a,[&](unsigned id) {
            unsigned i=a+id;
            thread_local Surface s;
            auto& p=g.patches[i];
            s.decode(g,p,heights.data()+(g.offset[i]-g.offset[a]));
            unsigned index=0;
            topology(p.rate,[&](unsigned u,unsigned v,unsigned w) {
                Instance q(s.xyz[u],s.xyz[v],s.xyz[w],start[i]+index,p.face.mat>>16);
                data[(start[i]-start[a])+index]=q.params;
                if(index==0&&(id==0||i%811==17||(!a&&i<64)))check[id]=q.direct(detail);
                index++;
            });
        });
        gpuSecs+=gpu.run(data.data(),integrated.data(),rows);
        parallel(b-a,[&](unsigned id) {
            unsigned i=a+id;
            auto& m=values[id];
            unsigned first=start[i]-start[a],end=start[i+1]-start[a];
            for(unsigned k=first;k<end;k++) {
                auto& t=integrated[k];
                double area=data[k].gram[3];
                if(t.valid!=facets||!(t.area>.9999f&&t.area<8.f&&area>0.&&
                  t.gloss>=0.f&&t.gloss<1.0001f&&t.slope>=0.f&&t.slope<=1.0001f)) {
                    m.err++; continue;
                }
                m.base+=area;m.area+=t.area*area;m.rough+=t.slope*area;m.spec+=t.gloss*area;
                m.faces+=Count(t.valid);
                if(k==first&&check[id].valid) {
                    auto& q=check[id];
                    m.checks++;
                    if(q.valid!=t.valid||abs(q.area-t.area)>.000046f||
                       abs(q.slope-t.slope)>.000046f||abs(q.gloss-t.gloss)>.000046f)m.err++;
                }
            }
        });
        for(unsigned i=a;i<b;i++) {
            auto& v=values[i-a];
            if(v.err||v.base<=0.) {
                cerr<<"Error at patch "<<i<<"  invalid "<<v.err<<"  ref "<<check[i-a].area
                    <<" "<<check[i-a].slope<<" "<<check[i-a].gloss<<endl;
                throw runtime_error("Crystal validation failed");
            }
            Weight meter={float(v.area/v.base),float(v.rough/v.base),float(v.spec/v.base),float(v.base)};
            put(measures,&g.patches[i].face.src,1); put(measures,&meter,1);
            sums.area+=v.area;sums.base+=v.base;sums.rough+=v.rough;sums.spec+=v.spec;
            sums.faces+=v.faces;sums.checks+=v.checks;
        }
        double elapsed=chrono::duration<double>(chrono::steady_clock::now()-begin).count();
        unsigned progress=unsigned(100*start[b]/count);
        if(!a||progress>marker||start[b]>=count) {
            marker=progress;
            cout<<min(100u,progress)<<"%  "<<sums.faces<<" measured  "<<sums.checks
                <<" direct checks  "<<elapsed<<" s  GPU "<<gpuSecs<<" s"<<endl;
        }
    }
    measures.close();
    if(!measures||sums.faces<count*facets||(!limit&&sums.faces!=g.head.triangles*facets))
        throw runtime_error("Incomplete film");
    cout<<setprecision(15)<<"Evaluated "<<sums.faces<<" triangles with "<<sums.checks
        <<" independent geometry checks.\nBase "<<sums.base*.00005<<" m2. Detailed "<<sums.area*.00005
        <<" m2. Average slope variance "<<sums.rough/sums.base<<" specular "<<sums.spec/sums.base<<endl;
}
}

int main(int argc,char** argv) try {
    if(argc!=7) {
        cerr<<"crystals crystals.metal West.pdmm grain.raw West.grit crystals.bin parentLimitOrZero\n";
        return 1;
    }
    @autoreleasepool {process(argv[1],argv[2],argv[3],argv[4],argv[5],stoull(argv[6]));}
    return 0;
} catch(const exception& e) {cerr<<e.what()<<'\n';return 2;}
