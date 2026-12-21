// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
#include "relief.h"

int main(int argc,char** argv) try {
    if(argc==6&&string(argv[1])=="bake") {
        bake(argv[2],argv[3],argv[4],stoull(argv[5]));
    } else if(argc==4&&string(argv[1])=="verify") {
        verify(argv[2],argv[3]);
    } else {
        cerr<<"relief bake control.bin grain.raw west.pdmm triangle_count\n";
        return 1;
    }
    return 0;
} catch(const exception& e) {
    cerr<<e.what()<<'\n';return 2;
}
