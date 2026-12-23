// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Glacial air over the tower. Distances in the
// sky are relative to the apparent radius of the same full moon.
(() => {
    'use strict';
    window.polarisAtmosphere=`
        // Adjacent z-slices sit a fixed distance apart in a seamless
        // noise atlas. A column of air can evolve and advect at once.
        float column(vec3 p) {
            float layer=floor(p.z);
            float f=fract(p.z);
            vec2 uv=p.xy+vec2(29.,47.)*layer;
            return mix(noise(uv),noise(uv+vec2(29.,47.)),f*f*(3.-2.*f));
        }
        float moisture(vec3 p) {
            float sum=0.,h=.536;
            const mat2 shift=mat2(1.779,.985,-.985,1.779);
            for(int i=0;i<5;i++){
                sum+=h*column(p);
                p=vec3(shift*p.xy,p.z*1.57+1.8);
                h*=.484;
            }
            return sum;
        }
        vec3 clouds(vec3 background,vec2 place,float seconds) {
            vec2 ray=place/max(.001,length(place));
            float delta=max(0.,length(place)-.97);
            float forward=exp(-delta*.424);
            // Two air masses at different heights. All detail including
            // the crests and scalloped edges moves in cloud coordinates.
            vec2 p=vec2(.769*place.x+.317*place.y,1.34*place.y-.393*place.x);
            vec3 high=vec3(p*.676+vec2(.072,-.012)*seconds,35.43+.009*seconds);
            vec3 low=vec3(p*1.39+vec2(.219,-.051)*seconds,112.75+.017*seconds);
            float cirrus=moisture(high+vec3(89.6,85.2,.0));
            float wave=column(low*vec3(.64,.773,.693)+vec3(21.,34.5,28.1));
            low.xy+=vec2(.609,-.21)*(wave-.5)+vec2(-.772,.533)*(cirrus-.5);
            float cover=moisture(low);
            // Ice is optically thin on its bright side. Use a short ray
            // toward the moon to find how much of the edge is lit.
            vec3 lightDir=vec3(.113*ray.x,.224*ray.y,.31);
            float upwind=moisture(low-lightDir);
            float beyond=column((low-lightDir*2.31)*.726);
            float shadow=clamp(.44*upwind+.19*beyond+.37*cirrus,0.,1.);
            float edge=smoothstep(.016,.251,cover-upwind+.041);
            float plate=smoothstep(.394,.765,(cover+wave)*.5);
            float line=smoothstep(.44,.77,cirrus*.614+wave*.386);
            float columnDepth=.44*cirrus+.451*cover+.109*wave;
            float fog=smoothstep(.398,.79,columnDepth);
            // Integrate the silver lining, a wind-sheared interior and
            // the near face in optical depth, not display opacity.
            float optical=.018+.316*line+.352*plate+fog*.91;
            float inScatter=.35*plate+line*.196+.41*fog;
            float thin=.16+.19*wave;
            vec3 light=vec3(.071,.104,.167)+vec3(.076,.108,.152)*cirrus;
            vec3 rim=vec3(.591,.744,1.)*(.21+.52*forward);
            vec3 fill=rim*exp(-1.19*shadow)*(thin+inScatter+edge*1.483);
            float trans=exp(-optical*(1.-.52*forward));
            vec3 result=background*trans+(light+fill)*(1.-trans);
            result+=vec3(.356,.548,.782)*edge*inScatter*(.17+.267*forward);
            return result;
        }
    `;
})();
