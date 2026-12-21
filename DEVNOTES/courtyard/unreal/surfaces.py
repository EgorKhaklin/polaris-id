# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Prepare the Unreal texture sources, retaining OpenGL normal maps.

The architectural passes use a second CC0 scan at its original 4K
resolution. Keep those masters outside the web root.
"""
from hashlib import sha256
import os
from pathlib import Path
import subprocess

from materials import MAPS

site=Path(os.environ["POLARIS_SITE"]).resolve()
dest=Path(os.environ['POLARIS_SET']).resolve()/'texture'
dest.mkdir(parents=True,exist_ok=True)
base='https://dl.polyhaven.org/file/ph-assets/Textures/jpg/4k/rock_01/rock_01_'
rock={
    'abbey-diff': ('diff','8124b71464ec2530e39c84d3bc2ebf3ff5319480e23cd6ec59556764b09f19f8'),
    'abbey-nor_gl': ('nor_gl','f3e9562ca36a97a429cb180692c6f001c1415232965f63056709d4a2cf687a4e'),
    'abbey-arm': ('arm','44f2d01e8d5c824098ad8101d69fd0ebd3340ffa7c5724e0d77d5a82ecda61f1'),
    'abbey-disp': ('disp','d83104acb3e91382a3ef0e08f96eb7b1487bd63a31354e8234f8e4066f87ce1f'),
    'grain-disp': ('disp','41a7d477f12f254f1111fc5a3a4ee3014e6d466658016f94b1f1a1acf589110d'),
    'grain': ('diff', '8fcb8d2a6726b5fa16fac99cabdc85e9f6d0273a1297f35757c9f931349046f9'),
    'grain-normal': ('nor_gl', '6612ee4b8128d08ed04854b490f6d48fd9370513f4f14c7075d5df95708a0bd2'),
    'grain-arm': ('arm', 'fe52c6d7dac98a8a5fcfc397d21ddbf729dbe859d65ca8a4e46b2b0933f45823'),
}


def stone(name,png):
    channel,digest=rock[name]
    original=dest/(name+'.jpg')
    uri=('https://dl.polyhaven.org/file/ph-assets/Textures/jpg/8k/medieval_blocks_05/'
         'medieval_blocks_05_'+channel+'_8k.jpg' if name.startswith('abbey-') else base+channel+'_4k.jpg')
    if not original.exists():
        subprocess.run(['curl','-fsSL','--proto','=https','--retry','2',
                        uri,'-o',str(original)],check=True)
    if sha256(original.read_bytes()).hexdigest()!=digest:
        raise ValueError("Unexpected content for "+name)
    if png.exists():
        return
    params=['ffmpeg','-hide_banner','-v','error','-y','-i',str(original),'-frames:v','1']
    if name in ('abbey-disp','grain-disp'):
        params.extend(['-pix_fmt','gray','-f','rawvideo'])
    else:
        params.extend(['-pix_fmt','rgb24','-compression_level','3'])
    subprocess.run(params+[str(png)],check=True)


stone('abbey-disp',dest/'depth.raw')
stone('grain-disp',dest/'grain.raw')
for key,pair in MAPS.items():
    for path,suffix in zip(pair,('','_N')):
        png=dest/('T_'+key+suffix+'.png')
        if not path:
            continue
        if path.startswith('#'):
            if not png.exists():
                subprocess.run(['node',str(Path(__file__).with_name('leads.cjs'))],check=True)
        elif path.startswith('@'):
            stone(path[1:],png)
        else:
            src=Path(__file__).with_name(path[1:]+'.webp') if path.startswith('$') else site/(path+'.webp')
            subprocess.run(['dwebp','-quiet',str(src),'-o',str(png)],check=True)
