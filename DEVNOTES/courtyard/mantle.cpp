// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Offline XPBD simulation of a circular mantle. World distances are cm,
// +Y points down and +Z runs from the courtyard to the door. The camera
// and all the human joint transforms use the same coordinate system.
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <vector>
#include <limits>
#include <stdexcept>

// 0 is the outer coat, 1 the hood and 2 the shoulder cape.
#ifndef PANEL
#define PANEL 0
#endif
constexpr int panel=PANEL;
constexpr int columns=panel==1?64:88, rows=panel==1?34:panel==2?17:39, count=columns*rows;
constexpr int hz=180, fps=30;
constexpr float dt=1.0f/hz, tau=6.2831853f;
#include "cloth.h"
std::istream &operator>>(std::istream &in, Vec &v){return in>>v.x>>v.y>>v.z;}
struct Body {
    Vec root, ankle[2], knee[2];
    float facing, phase, spine;
    bool read(std::istream& f) {
        float ignored;
        f>>root>>facing>>phase;
        for(int i=0;i<2;i++) f>>ankle[i]>>ignored>>knee[i]>>ignored;
        f>>spine;
        return bool(f);
    }
    Vec head(Vec p) const {
        float yaw=facing-.149f+.043f*std::sin(phase-.58f);
        float pitch=.056f+.015f*std::sin(phase*2.f-.41f);
        float y=p.y+153.f;
        p.y+=p.z*pitch+spine;
        p.z-=y*pitch;
        p.x+=.56f*std::sin(phase-.48f);
        p.z+=4.63f+.65f*std::sin(2*phase+.28f);
        return root+p.yaw(yaw);
    }
    Vec torso(Vec p) const {
        float a=smooth((-p.y-80.f)/75.f);
        float turn=facing+.109f*std::cos(phase-.2f)*(a*1.45f-.45f);
        p.z+=a*(3.7f+1.02f*std::sin(phase*2.f+.35f));
        p.y+=a*(.029f*p.x*std::sin(phase)+.85f*spine);
        p.x+=a*std::sin(phase);
        return root+p.yaw(turn);
    }
};
Vec target(const Body& actor,Vec rest) {
    if (panel!=1) return actor.torso(rest);
    float d=smooth((-rest.y-149.f)/18.f);
    return actor.head(rest)*d+actor.torso(rest)*(1-d);
}
struct Node {
    Vec rest,p,prior,attachment;
    float weight;
    bool pin;
};
std::array<Node,count> cloth;
int at(int i,int j){return j*columns+(i+columns)%columns;}
struct Thread {
    int a,b;
    float length, compliance, lambda;
    void enforce() {
        auto &x=cloth[a], &y=cloth[b];
        Vec r=x.p-y.p;
        float d=std::sqrt(dot(r,r)+1e-9f);
        float dl=(-(d-length)-compliance*lambda)/(x.weight+y.weight+compliance);
        Vec q=r*(dl/d);
        x.p+=q*x.weight;
        y.p-=q*y.weight;
        lambda+=dl;
    }
};
std::vector<Thread> threads;
void join(int i,int j,int x,int y,float compliance) {
    if (y>=rows) return;
    int a=at(i,j), b=at(x,y);
    if(cloth[a].pin && cloth[b].pin) return;
    threads.push_back({a,b,len(cloth[a].rest-cloth[b].rest),compliance/dt/dt,0.f});
}
void tailor(const Body& actor) {
    for(int j=0;j<rows;j++) for(int i=0;i<columns;i++) {
        auto &node=cloth[at(i,j)];
        float u=j/float(rows-1), a=tau*(i/float(columns)-.5f);
        float shoulder=smooth(u/.078f), flare=smooth((u-.29f)/.74f);
        float t=a+.067f*std::sin(3.f*a+.74f)+.051f*std::sin(u*4.f+1.05f*a);
        float pleat=std::sin(12*t+.53f*std::cos(3*a)-1.5f*u)+.36f*std::sin(18*t+2*u)+.16f*std::sin(30*t+u);
        float folds=pleat*(1.27f+1.63f*u);
        float x=std::sin(a)*(19.f+7.6f*shoulder-2.9f*std::sin(u*4.f)+8.74f*flare+folds);
        float back=std::cos(a);
        float z=-back*(13.f+2.24f*shoulder+14.1f*flare+folds)-4.21f*flare;
        float y=-154.f+132.4f*u+smooth((u-.7f)/.3f)*(4.72f*back+1.68f*std::cos(a*3.f)+.41f*std::sin(a*7.f));
        node.pin=j<=3;
        if (panel==1) {
            // A two-piece hood. Shape the crown around the skull, then
            // ease extra cloth into the neckline, with a low rear point.
            float crown=std::min(1.f,u/.38f);
            float arc=std::sin(crown*1.53f+.025f);
            float base=smooth((u-.375f)/.625f);
            float tail=std::pow(sat(back),4.f);
            float gather=smooth((u-.273f)/.44f);
            float wave=u*23.5f+1.93f*std::sin(a-1.f)+.88f*std::sin(a*3.f);
            float roll=(1.65f*std::sin(wave)+.33f*std::sin(wave*2.2f))*gather;
            float pleating=.71f*std::sin(a*6.f+2.8f*u)+.26f*std::sin(13.f*a+3.1f*u);
            float edge=.5f*std::sin(a*2.5f);
            x=std::sin(a)*arc*(12.65f+pleating+roll+15.6f*base)+.64f*std::sin(u*5.3f);
            z=5.39f-4.83f*base-back*arc*(15.75f+pleating*.9f+roll+7.42f*base+tail*3.8f*base);
            y=-188.16f+16.02f*(1.f-std::cos(crown*1.57f))
                +std::max(0.f,u-.38f)*41.17f+(11.71f*tail+1.18f*edge)*base
                +.71f*std::sin(a*3.f+1.17f)*gather;
            node.pin=j<=1 || (std::abs(a)>2.53f && u>.43f);
        } else if (panel==2) {
            // The storm cape is pinned only at the neckline. Its scalloped
            // outside edge can lift and settle over the coat and upper arm.
            float shoulder=smooth(u/.51f);
            float g=1.28f*std::sin(a*12.f+.59f*std::sin(a*5.f)+u*1.93f)+.53f*std::sin(a*19.f-1.38f*u);
            x=std::sin(a)*(18.39f+10.53f*shoulder+u*4.4f+g*u);
            z=-back*(14.52f+3.13f*shoulder+u*4.25f+g*u)-1.23f*u;
            y=-155.6f+u*(31.9f+5.5f*back+2.1f*std::cos(a*3.f)-1.4f*std::sin(a*1.7f));
            node.pin=j<3;
        }
        node.rest={x,y,z};
        node.p=target(actor,node.rest);
        node.prior=node.p-Vec{82.f,0.f,84.f}*dt;
        node.attachment=node.prior;
        // A doubled hem and the folded centre seam of the hood carry
        // more mass per unit area than the broad single layer of wool.
        float hem=j==rows-1?.49f:j==rows-2?.235f:0.f;
        float seam=panel==1 && std::abs(a)<.15f?.34f:0.f;
        node.weight=node.pin?0.f:1.f/(1.f+hem+seam);
    }
    for(int j=0;j<rows;j++) for(int i=0;i<columns;i++) {
        // Warp, weft, bias shear and flexural resistance. Longer chord
        // constraints preserve the stiff rolled hem and broad pleats.
        join(i,j,i,j+1,1.3e-7f);
        join(i,j,i+1,j,2.3e-7f);
        join(i,j,i+1,j+1,2.2e-5f);
        join(i,j,i-1,j+1,2.2e-5f);
        join(i,j,i+2,j,j>rows-3?2.9e-5f:1.5e-4f);
        join(i,j,i,j+2,7.7e-5f);
        join(i,j,i,j+4,2.4e-4f);
        if(panel==0 && j>=4) threads.push_back({at(i,j),at(i,2),
            len(cloth[at(i,j)].rest-cloth[at(i,2)].rest)*1.002f,.047f,0.f});
    }
}
struct Capsule {
    Vec a,axis;
    float inv,r0,change;
    Capsule(Vec x,Vec y,float start,float end):a(x),axis(y-x),
        inv(1.f/std::max(.001f,dot(axis,axis))),r0(start),change(end-start){}
    void project(Vec& p) const {
        Vec q=p-a;
        float u=sat(dot(q,axis)*inv);
        Vec r=q-axis*u;
        float d=dot(r,r), rad=r0+u*change;
        if(d<rad*rad) p+=r*(rad/std::sqrt(d+1e-8f)-1);
    }
};
// Hash nearby vertices once per substep. Neighbours on the same panel
// are joined by threads. Contacts here separate opposing folds.
struct Contact {int a,b;};
std::vector<Contact> contacts;
void contactPairs() {
    static int bins[32768], next[count];
    std::fill_n(bins,32768,-1);
    auto hash=[](int x,int y,int z){return (x*3653 ^ y*9857 ^ z*1933)&32767;};
    contacts.clear();
    for(int j=(panel==1?7:panel==2?3:4);j<rows;j++) for(int i=0;i<columns;i++){
        int k=at(i,j);
        Vec v=cloth[k].p;
        int x=int(std::floor(v.x*.25f)),y=int(std::floor(v.y*.25f)),z=int(std::floor(v.z*.25f));
        for(int dx=-1;dx<=1;dx++) for(int dy=-1;dy<=1;dy++) for(int dz=-1;dz<=1;dz++){
            for(int p=bins[hash(x+dx,y+dy,z+dz)];p>=0;p=next[p]){
                int dist=std::abs(i-p%columns);
                if(std::abs(j-p/columns)<=2 && std::min(dist,columns-dist)<=3) continue;
                Vec r=v-cloth[p].p;
                if(dot(r,r)<10.24f) contacts.push_back({k,p});
            }
        }
        int h=hash(x,y,z);
        next[k]=bins[h]; bins[h]=k;
    }
}
// Each layer is simulated against the actual motion of the layer underneath
// it, in the order coat, cape, hood. Only the upper part of the coat can
// touch the cape. These transient collision meshes stay in the bake folder.
struct Underlayer {
    static constexpr int width=192, height=87, n=88;
    static constexpr int ringCount=panel==1?17:19;
    float field[height][width]{};
    Vec origin;
    std::ifstream input;
    std::ofstream output;
    void open() {
        if(panel!=0) {
            input.open(panel==2?"coat.motion":"cape.motion",std::ios::binary);
            if(!input) throw std::runtime_error("bake coat, cape, hood in that order");
        }
        if(panel!=1) output.open(panel==0?"coat.motion":"cape.motion",std::ios::binary);
    }
    void save() {
        if(panel!=1) {
            for(int i=0;i<(panel==0?19:17)*columns;i++)
                output.write(reinterpret_cast<const char*>(&cloth[i].p),sizeof(Vec));
            if(!output) throw std::runtime_error("cannot store contact mesh");
        }
    }
    static float bearing(Vec d) {
        return width*(.5f+std::atan2(d.x,-d.z)/tau);
    }
    struct Point { float a,y,r; };
    static int wrap(int i) { return (i+width)%width; }
    void triangle(Point a,Point b,Point c) {
        // Unwrap triangles that cross the back seam. Store the outermost
        // radius in each direction so folds cannot pass through one another.
        for(Point *p:{&b,&c}) {
            if(p->a-a.a>width/2)p->a-=width;
            if(p->a-a.a< -width/2)p->a+=width;
        }
        float ax=b.a-a.a,ay=b.y-a.y,bx=c.a-a.a,by=c.y-a.y;
        float d=ax*by-ay*bx;
        if(std::abs(d)<1.e-5f) return;
        int first=std::ceil(std::min({a.a,b.a,c.a}));
        int last=std::floor(std::max({a.a,b.a,c.a}));
        int low=std::max(0,(int)std::ceil(std::min({a.y,b.y,c.y})));
        int high=std::min(height-1,(int)std::floor(std::max({a.y,b.y,c.y})));
        for(int j=low;j<=high;j++)for(int i=first;i<=last;i++) {
            float u=((i-a.a)*by-(j-a.y)*bx)/d;
            float v=(ax*(j-a.y)-ay*(i-a.a))/d;
            if(u>=-.001f&&v>=-.001f&&u+v<=1.001f) {
                float& cap=field[j][wrap(i)];
                cap=std::max(cap,a.r+u*(b.r-a.r)+v*(c.r-a.r));
            }
        }
    }
    void advance(const Body &body) {
        if(panel==0) return;
        origin=body.torso({0,-144,0});
        origin.y-=19;
        std::array<Vec,n*ringCount> layer;
        input.read(reinterpret_cast<char*>(layer.data()),sizeof(layer));
        if(!input) throw std::runtime_error("incomplete contact mesh");
        for(auto& row:field) std::fill_n(row,width,0.f);
        Point rings[n*ringCount];
        for(int i=0;i<n*ringCount;i++) {
            Vec v=layer[i]-origin;
            rings[i]={bearing(v),v.y,std::sqrt(v.x*v.x+v.z*v.z)};
        }
        for(int j=0;j<ringCount-1;j++)for(int i=0;i<n;i++){
            int a=j*n+i,b=j*n+(i+1)%n;
            triangle(rings[a],rings[a+n],rings[b]);
            triangle(rings[b],rings[a+n],rings[b+n]);
        }
        // Roll the collar over the upper edge of the supporting layer.
        for(int i=0;i<width;i++) {
            for(int j=18;j>1;j--) {
                field[j-1][i]=std::max(field[j-1][i],field[j][i]-1.55f);
            }
        }
    }
    void drape(Vec &p,float strength) const {
        Vec d=p-origin;
        if(d.y<1||d.y>=height-2) return;
        float angle=bearing(d);
        int a=int(angle),b=int(d.y);
        float u=angle-a,v=d.y-b;
        auto get=[&](int i,int j) { return field[j][wrap(i)]; };
        float x=get(a,b),y=get(a+1,b),z=get(a,b+1),w=get(a+1,b+1);
        float upper=x+u*(y-x),lower=z+u*(w-z);
        float radius=upper+v*(lower-upper);
        float r=std::sqrt(d.x*d.x+d.z*d.z);
        float penetration=radius+(panel==1?.89f:.69f)-r;
        if (penetration<=0||r<1.f||radius<4.f) return;
        float along=std::clamp(((y-x)*(1-v)+(w-z)*v)*width/(r*tau),-1.f,1.f);
        float drop=std::clamp(lower-upper,-1.3f,1.3f);
        Vec out={d.x/r,0.f,d.z/r};
        Vec normal=out-Vec{-out.z*along,drop,out.x*along};
        p+=normal*(strength*std::min(penetration,1.65f)/dot(normal,normal));
    }
};
Underlayer lining;
// Sample the same advected weather as the crystals and spruce in
// courtyard.js. Time zero is the first heel approach after the invitation.
Vec breeze(Vec p,float time) {
    float phi=time+12.81f+.0035f*p.x-.0027f*p.z+.0014f*p.y;
    float gust=.59f*std::sin(1.64f*phi+.31f)+.31f*std::sin(2.567f*phi+1.8f)
        +.23f*std::cos(.74f*phi-1.86f)+.12f*std::sin(4.13f*phi+.007f*p.y);
    float lee=1-.45f*smooth((p.z-612.f)/202.f);
    float shear=1-.46f*smooth((p.y-104.f)/64.f);
    float eddy=std::sin(4.6f*time+.018f*p.x-.027f*p.y);
    return Vec{-36.f-33.f*gust+12.f*eddy,-4.f+7.f*eddy,-25.f-21.f*gust}*(lee*shear);
}
void solve(const Body &actor,float time) {
    lining.advance(actor);
    std::vector<Capsule> skin;
    skin.emplace_back(actor.torso({0,-143,0}),actor.torso({0,-84,0}),15.7,14.6);
    for(int i=0;i<2;i++) {
        float s=i?1:-1;
        Vec hip=actor.torso({s*9.4f,-93,0});
        skin.emplace_back(hip,actor.knee[i],11.2f,9.3f);
        skin.emplace_back(actor.knee[i],actor.ankle[i],9.5f,7.75f);
        Vec toe=actor.ankle[i]+Vec{0.f,3.f,16.f}.yaw(actor.facing);
        skin.emplace_back(actor.ankle[i],toe,7.53f,6.35f);
        Vec upper=actor.torso({s*20.3f,-142.f,0.f});
        Vec elbow=actor.torso({s*21.2f,-112.f,s*8.1f*std::cos(actor.phase+.16f)-1.3f});
        Vec wrist=actor.torso({s*19.5f,-84.35f,s*12.68f*std::cos(actor.phase+.067f)+6.4f});
        skin.emplace_back(upper,elbow,7.2f,6.1f);
        skin.emplace_back(elbow,wrist,6.35f,5.86f);
        skin.emplace_back(actor.torso({s*9.f,-142,0}),hip,13.9f,10.14f);
    }
    std::array<Vec,count> normals;
    for(int j=(panel==1?2:panel==2?3:4);j<rows;j++) for(int i=0;i<columns;i++) {
        Vec across=cloth[at(i+1,j)].p-cloth[at(i-1,j)].p;
        Vec down=cloth[at(i,std::min(j+1,rows-1))].p-cloth[at(i,j-1)].p;
        normals[at(i,j)]=unit(cross(down,across));
    }
    for(int k=0;k<count;k++) {
        auto &n=cloth[k];
        Vec pin=target(actor,n.rest);
        if(n.pin){n.p=pin;n.prior=pin;continue;}
        Vec v=(n.p-n.prior)*(1.f/dt);
        // Dissipation in the lining acts on motion relative to the
        // skull and shoulders. Preserve the velocity of the traveller,
        // and leave the broad hanging panels free to trail in the wind.
        if(panel>0) {
            Vec relative=v-(pin-n.attachment)*(1.f/dt);
            float collar=smooth((-n.rest.y-129.f)/43.f);
            v-=relative*(dt*(panel==1?5.8f+6.5f*collar:3.6f));
            n.attachment=pin;
        }
        Vec air=breeze(n.p,time);
        float normalSpeed=std::clamp(dot(air-v,normals[k]),-380.f,380.f);
        // Force on a 620 g/m² mantle with drag normal to the cloth.
        Vec drag=normals[k]*(.0103f*normalSpeed*std::abs(normalSpeed))+(air-v)*.55f;
        Vec force=Vec{0,981,0}+drag*n.weight;
        n.prior=n.p;
        n.p+=v*(dt*.996f)+force*(dt*dt);
        float stiff=1-smooth((n.rest.y+148)/72.f);
        if(panel==1) n.p+=(pin-n.p)*(.008f+.014f*smooth((-n.rest.y-162.f)/16.f));
        else if(panel==2) n.p+=(pin-n.p)*(.006f+.039f*smooth((-n.rest.y-127.f)/23.f));
        else n.p+=(pin-n.p)*(.093f*stiff*stiff+.00014f);
    }
    contactPairs();
    for(auto &c:threads)c.lambda=0;
    const Vec cranium=actor.head({0,-174.18f,5.73f});
    const Vec pivot=actor.torso({0,-144.1f,0});
    const float separation=panel==1?.83f:panel==2?1.26f:1.746f;
    for(int solve=0;solve<8;solve++) {
        if(solve&1) for(auto it=threads.rbegin();it!=threads.rend();++it) it->enforce();
        else for(auto &t:threads)t.enforce();
        for(auto pair:contacts){
            Node& a=cloth[pair.a];
            Node& b=cloth[pair.b];
            Vec d=a.p-b.p;
            float len2=dot(d,d);
            float mass=a.weight+b.weight;
            if(mass>0 && len2<separation*separation){
                float distance=std::sqrt(len2+1e-7f), depth=separation-distance;
                Vec normal=d*(1.f/distance);
                // Friction acts on relative slip. In a freely translating
                // fold it must not take momentum out of both layers.
                Vec slip=d-(a.prior-b.prior);
                Vec tangent=slip-normal*dot(slip,normal);
                float grip=std::min(.53f,.4f*depth/(len(tangent)+1e-6f));
                Vec delta=(normal*depth-tangent*grip)*(.78f/mass);
                a.p+=delta*a.weight;
                b.p-=delta*b.weight;
            }
        }
        for(int k=0;k<count;k++){
            if(cloth[k].pin) continue;
            Vec& p=cloth[k].p;
            if (panel==1) {
                Vec d=p-cranium;
                float q=d.x*d.x/(11.6f*11.6f)+d.y*d.y/(13.34f*13.34f)+d.z*d.z/(12.38f*12.38f);
                if(q<1) p=cranium+d*(1.f/std::sqrt(q+1e-7f));
            }
            if (panel>0) {
                Vec arm=(p-pivot).yaw(-actor.facing-.109f*std::cos(actor.phase-.2f));
                float fall=smooth((arm.y+15.f)/16.f);
                float w=panel==1?13.6f+13.93f*fall:18.f+11.89f*fall;
                float d=panel==1?15.05f+6.65f*fall:16.38f+2.53f*fall;
                float f=arm.x*arm.x/(w*w)+arm.z*arm.z/(d*d);
                if (f<1 && arm.y>-21.7f) {
                    float s=1.f/std::sqrt(f+1e-9f);
                    Vec move=Vec{arm.x,0.f,arm.z}*((s-1)*smooth((arm.y+21.7f)/10.5f));
                    p+=move.yaw(actor.facing+.109f*std::cos(actor.phase-.2f));
                }
                if(solve%2 || solve==6) lining.drape(p,.69f);
            } else {
                for(const Capsule &s:skin)s.project(p);
                float ground=p.z<780.f?165.f:p.z<814.f?150.f:p.z<848.f?135.f:120.f;
                p.y=std::min(p.y,ground-.75f);
            }
        }
    }
}
template<class T> void write(std::ostream& f,T n) { f.write(reinterpret_cast<const char*>(&n),sizeof(n)); }
int main() {
    // The pose stream includes the walk through the trees. Derive its
    // duration from the same 180 Hz clock as the gait and the lens.
    std::vector<Body> path;
    Body body;
    while(body.read(std::cin)) path.push_back(body);
    const int lead=int(path.size())-1045;
    if(lead<0 || lead>hz*22 || lead%hz) throw std::runtime_error("Invalid walk length");
    const int samples=140+lead/(hz/fps);
    lining.open();
    std::ofstream out(panel==1?"cowl.bin":panel==2?"cape.bin":"mantle.bin",std::ios::binary);
    // The high byte of the frame rate stores the number of fractional
    // bits. Extra precision on the head avoids steps in grazing highlights
    // when the eye passes very close to the crown.
    constexpr int bits=panel==1?7:panel==2?6:5;
    for(int x:{columns,rows,samples,fps|(bits<<8)}) write(out,uint16_t(x));
    // Filter the solved displacement *from* the moving body before
    // sampling at 30 Hz. A symmetric window rejects collision vibrations
    // above the Nyquist frequency without delaying the heel strikes.
    constexpr int support=15, window=support*2+1;
    std::array<float,window> kernel;
    float sum=0;
    for(int i=0;i<window;i++) {
        float x=(i-support)/(panel==1?5.f:4.2f);
        sum+=kernel[i]=std::exp(-.5f*x*x);
    }
    for(auto& v:kernel) v/=sum;
    std::vector<std::array<Vec,count>> residual(window);
    std::array<Body,window> bodies;
    int frame=0;
    std::vector<short> prev(count*3);
    int escapes=0;
    for(int tick=-hz;frame<samples;tick++) {
        body=path.at(tick+hz);
        if(tick==-hz)tailor(body);
        solve(body,(tick-lead)*dt);
        lining.save();
        const int index=(tick+hz)%window;
        bodies[index]=body;
        for(int k=0;k<count;k++)
            residual[index][k]=cloth[k].p-target(body,cloth[k].rest);
        if(tick<support || (tick-support)%(hz/fps)!=0) continue;
        const Body& centre=bodies[(index+window-support)%window];
        int j=0;
        for(int k=0;k<count;k++) {
            Vec local=target(centre,cloth[k].rest)-centre.root;
            for(int i=0;i<window;i++) local+=residual[(index+1+i)%window][k]*kernel[i];
            for(float value:{local.x,local.y,local.z}) {
                if(!std::isfinite(value)||std::abs(value)>250.f) {std::cerr<<"invalid fold at "<<tick<<"\n";return 1;}
                int pos=int(std::round(value*(1<<bits)));
                int delta=pos-prev[j];
                if(frame==0)write(out,int16_t(pos));
                else if(delta<-127 || delta>127) {
                    write(out,int8_t(-128));write(out,int16_t(pos));++escapes;
                } else write(out,int8_t(delta));
                prev[j++]=pos;
            }
        }
        ++frame;
    }
    if(!out) throw std::runtime_error("Unable to write garment");
    std::cout<<count<<" moving vertices, "<<threads.size()<<" constraints, "<<frame<<" frames, "<<escapes<<" absolute corrections.\n";
}
