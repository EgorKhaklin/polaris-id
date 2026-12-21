# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Make the reference views for the GL renderer or a lossless shooting manifest."""
import argparse
import json
import math
import os
from pathlib import Path
import subprocess

root=Path(os.environ['POLARIS_SET']).resolve()
site=Path(os.environ['POLARIS_SITE']).resolve()
data=json.loads((root/'camera'/'lens.json').read_text())
w,h=data['size']
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('stage',choices=('film','proof','web'))
parser.add_argument('--out',type=Path,help='Separate directory for a preview set')
args=parser.parse_args()
film=args.stage=='film'
where=root/'prints'/'Plate'
out=args.out or (where if film else site/'cathedral')
out.mkdir(parents=True,exist_ok=True)
record={'aspect':w/h,'rate':data.get('rate',0),'continuous':data.get('continuous',False),'frames':[]}
# Alternate views of the transept, towers and jambs are for inspection
# only. Inserting them in the path puts the last few keys out of order.
frames=data['frames'][:data.get('coverage',len(data['frames']))]
def depths():
    folder=root/'rays'/'holdout'
    folder.mkdir(exist_ok=True)
    parts=json.loads((root/'geo'/'set.json').read_text())['parts']
    offset=0
    ranges={}
    for part in parts:
        ranges[part['name']]=(offset,part['triangles'])
        offset+=part['triangles']
    # Bundle the occlusion distances with the sparse fallback. The film
    # uses a fresh camera exposure at every frame so it needs no history.
    door=data['door']
    width=min(w,1440)
    height=2*round(.5*width*h/w)
    stream=[(width,height,door['pin'],door['face']+door['back'],
             *ranges['LeftDoor'],*ranges['RightDoor'])]
    for i,frame in enumerate(frames):
        ref=max(126.,math.dist(frame['eye'],[0.,900.,15.]))
        frame['depth']=ref
        stream.append((i,*frame['eye'],*frame['look'],frame['fov'],ref,*frame['leaves'][:2]))
    subprocess.run([root/'depth',root/'rays'/'world.bin',folder],check=True,text=True,
                   input=''.join(' '.join(map(str,row))+'\n' for row in stream))
    return folder,width,height


if not film:
    directory,width,height=depths()
for i,frame in enumerate(frames):
    if i and frame['time']<=frames[i-1]['time']:
        raise ValueError(f'Camera track out of order at {i}')
    src=where/f'{i:04d}.png'
    if not src.is_file():
        raise FileNotFoundError(src)
    if not film:
        image='cut-'+str(i)+'.webp'
        temp=directory/f'{i:04d}.png'
        subprocess.run(['ffmpeg','-nostdin','-y','-v','error','-i',src,'-i',directory/f'{i:04d}.pgm',
                        '-filter_complex',f'[0:v]scale={width}:{height}:flags=lanczos,format=rgb24[c];'
                        '[c][1:v]alphamerge,format=rgba','-frames:v','1',temp],check=True)
        subprocess.run(['cwebp','-quiet','-sharp_yuv','-exact','-q','88','-m','5',
                        '-alpha_q','100',temp,'-o',out/image],check=True)
        temp.unlink()
        frame['name']=image
    else:
        frame['name']=src.name
    record['frames'].append(frame)
(out/'plates.json').write_text(json.dumps(record,separators=(',',':'))+'\n')
