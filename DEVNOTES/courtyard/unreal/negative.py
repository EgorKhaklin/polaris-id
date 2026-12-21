# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Index the moving stones in local coordinates with 16 bits per axis."""
from array import array
from pathlib import Path
import argparse
import struct
import sys

from masonry import compose


def stones(part,encode,lantern=False):
    """Return contiguous connected components of the dressed stone.

    Each emitted solid has a local run of vertices. A face joining a pair
    of rings extends the same run. This also handles open glass and roofs.
    Only the pivot and the index of the last vertex go over the wire.
    """
    ends=list(range(len(part.verts)))
    for face in part.faces:
        i=min(face)
        ends[i]=max(ends[i],max(face))
    # Brackets cast light into the negative, but the hinged bezel and
    # glowing pane are shaded in motion. Carry their material and pivot
    # in the size field so there is no second image on the return wall.
    labels={}
    if lantern:
        codes={"Iron":1,"Bronze":2,"Snow":3,"Fireglass":4}
        for face,skin in zip(part.faces,part.mat):
            labels[min(face)]=codes[skin]
    runs=[]
    start=0
    stop=0
    for i,last in enumerate(ends):
        stop=max(stop,last)
        if i<stop:
            continue
        vertices=part.verts[start:i+1]
        bounds=[(min(v),max(v)) for v in zip(*vertices)]
        x,y,z=encode([.5*(lo+hi) for lo,hi in bounds])
        size=round(max(hi-lo for lo,hi in bounds))
        size=max(1,min(size,32767))
        if lantern:
            size=-(labels[start]*256+min(size,255))
        runs.append((i+1,x,-z,y,size))
        start=i+1
    return runs


def compact(source):
    """Share the index layout of solids, never their positions or pivots.

    The same profile may be cut to different dimensions a thousand
    times. Its triangles have identical offsets from its first vertex.
    Keep just one copy of that connectivity, including the closing fan.
    """
    import io
    raw=memoryview(source)
    count,=struct.unpack_from('<I',raw)
    table={}
    body=io.BytesIO()
    k=4
    for _ in range(count):
        start=k
        points,indices,runs=struct.unpack_from('<III',raw,start)
        k+=36
        ends=struct.unpack_from('<'+'H'*runs*5,raw,k)[::5]
        k+=10*runs+6*points
        body.write(raw[start:k])
        tris=struct.unpack_from('<'+'H'*indices,raw,k)
        k=(k+2*indices+3)&~3
        j=base=0
        for end in ends:
            a=j
            while j<indices and tris[j]<end:
                j+=3
            sequence=array('H',(x-base for x in tris[a:j]))
            if sequence and max(sequence)>=end-base:
                raise ValueError('Crossed an independent solid')
            if sys.byteorder!='little':
                sequence.byteswap()
            key=sequence.tobytes()
            body.write(struct.pack('<H',table.setdefault(key,len(table))))
            base=end
        if (j,base)!=(indices,points):
            raise ValueError('Non-contiguous solids')
        body.write(bytes(-body.tell()%4))
    if k!=len(raw):
        raise ValueError('Corrupt source buffer')
    stream=io.BytesIO()
    stream.write(struct.pack('<4sII',b'PFT1',count,len(table)))
    for record in table:
        stream.write(struct.pack('<I',len(record)//2))
        stream.write(record)
        stream.write(bytes(-len(record)%4))
    stream.write(body.getbuffer())
    return stream.getvalue()


def emit(dest,options):
    pieces=compose("film" if options.film else "depth")
    count=0
    with dest.open('wb') as out:
        out.write(struct.pack('<I',len(pieces)))
        for name,part in pieces.items():
            if len(part.verts)>65535:
                raise ValueError('Split '+name+' at a natural joint')
            lower,upper=([f(p[j] for p in part.verts) for j in range(3)] for f in (min,max))
            centre=[(a+b)/2 for a,b in zip(lower,upper)]
            extent=[(b-a)/2+3 for a,b in zip(lower,upper)]
            # A gargoyle and a 90 m ridge use the same 16-bit format.
            # Reconstruct the local basis from the existing culling box.
            sx,sy,sz=[32767./a for a in extent]
            ox,oy,oz=centre
            def encode(v):
                a,b,c=v
                return round((a-ox)*sx),round((b-oy)*sy),round((c-oz)*sz)
            positions=array('h')
            for p in part.verts:
                x,y,z=encode(p)
                positions.extend((x,-z,y))
            indices=array('H')
            for face in part.faces:
                for i in range(2,len(face)):
                    indices.extend((face[0],face[i-1],face[i]))
            if sys.byteorder!='little':
                positions.byteswap()
                indices.byteswap()
            runs=stones(part,encode,name in ('PineLights','EastLights'))
            count+=len(runs)
            out.write(struct.pack('<III6f',len(part.verts),len(indices),len(runs),
                        centre[0],-centre[2],centre[1],extent[0],extent[2],extent[1]))
            for run in runs:
                out.write(struct.pack('<H4h',*run))
            positions.tofile(out)
            indices.tofile(out)
            if out.tell()%4:
                out.write(b'\0\0')
    if not options.film:
        dest.write_bytes(compact(dest.read_bytes()))
    print(dest,dest.stat().st_size,'bytes',count,'independent pieces')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output',type=Path)
    parser.add_argument('--film',action='store_true')
    options=parser.parse_args()
    emit(options.output,options)
