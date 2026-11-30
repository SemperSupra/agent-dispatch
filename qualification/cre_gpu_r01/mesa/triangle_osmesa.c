/* CRE GPU R01: actual OpenGL raster on CPU-only Mesa OSMesa.
 * This is a separate implementation/vantage from the Go CPU triangle oracle.
 * No Maxwell SASS, Tegra driver, hardware GPU or CUDA semantics are asserted.
 */
#include <GL/osmesa.h>
#include <GL/gl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { WIDTH=128, HEIGHT=96 };
static void fail(const char *msg) { fprintf(stderr, "MESA_REF_FAIL: %s\n", msg); exit(1); }

int main(int argc, char **argv) {
    if (argc != 3) fail("usage: mesa-triangle image.ppm renderer.txt");
    OSMesaContext ctx = OSMesaCreateContextExt(OSMESA_RGBA, 16, 0, 0, NULL);
    if (!ctx) fail("OSMesaCreateContextExt");
    unsigned char *rgba = calloc((size_t)WIDTH * HEIGHT * 4, 1);
    if (!rgba) fail("alloc");
    if (!OSMesaMakeCurrent(ctx, rgba, GL_UNSIGNED_BYTE, WIDTH, HEIGHT)) fail("OSMesaMakeCurrent");
    OSMesaPixelStore(OSMESA_Y_UP, 0); /* top-left array order; positive y downward */
    const char *renderer = (const char *)glGetString(GL_RENDERER);
    if (!renderer) fail("GL_RENDERER unavailable");
    if (!strstr(renderer,"llvmpipe") && !strstr(renderer,"softpipe"))
        fail("OSMesa did not select a qualified software-only renderer");
    const char *version = (const char *)glGetString(GL_VERSION);
    fprintf(stdout, "SOFTWARE_MESA_ONLY renderer=%s gl_version=%s\n",
            renderer, version ? version : "<unknown>");
    glDisable(GL_DITHER);
    glDisable(GL_BLEND);
    glDisable(GL_DEPTH_TEST);
    glDisable(GL_CULL_FACE);
    glDisable(GL_MULTISAMPLE);
    glViewport(0, 0, WIDTH, HEIGHT);
    glClearColor(16.0f/255.0f, 24.0f/255.0f, 32.0f/255.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glMatrixMode(GL_PROJECTION);
    glLoadIdentity();
    glOrtho(0,WIDTH,HEIGHT,0,-1,1);
    glMatrixMode(GL_MODELVIEW);
    glLoadIdentity();
    glShadeModel(GL_FLAT);
    glColor3ub(216,80,55);
    glBegin(GL_TRIANGLES);
    glVertex2i(18,82);
    glVertex2i(64,12);
    glVertex2i(112,80);
    glEnd();
    glFinish();
    if (glGetError() != GL_NO_ERROR) fail("OpenGL execution");
    FILE *f = fopen(argv[1],"wb");
    if (!f) fail("image file");
    if (fprintf(f,"P6\n%d %d\n255\n",WIDTH,HEIGHT) < 0) fail("PPM header");
    for (size_t i=0;i<(size_t)WIDTH*HEIGHT;i++) {
        if (fwrite(rgba+i*4,1,3,f) != 3) fail("PPM write");
    }
    if (fclose(f) != 0) fail("PPM close");
    FILE *r = fopen(argv[2],"wb");
    if (!r) fail("renderer receipt file");
    if (fprintf(r,"%s\n%s\n",renderer,version ? version : "UNKNOWN") < 0)
        fail("renderer receipt write");
    if (fclose(r) != 0) fail("renderer receipt close");
    free(rgba);
    OSMesaDestroyContext(ctx);
    return 0;
}
