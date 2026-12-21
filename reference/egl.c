#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <stdio.h>
#include <string.h>
#define OK(expr) do{if(!(expr)){fprintf(stderr,"%s EGL=%#x\n",#expr,eglGetError());return 2;}}while(0)
int main(){
 EGLDisplay d=eglGetDisplay(EGL_DEFAULT_DISPLAY);
 EGLint major,minor,count;
 OK(d!=EGL_NO_DISPLAY && eglInitialize(d,&major,&minor));
 printf("INIT %d.%d vendor=%s\n",major,minor,eglQueryString(d,EGL_VENDOR));
 EGLint attrs[]={EGL_SURFACE_TYPE,EGL_PBUFFER_BIT,EGL_RENDERABLE_TYPE,EGL_OPENGL_ES2_BIT,EGL_RED_SIZE,8,EGL_GREEN_SIZE,8,EGL_BLUE_SIZE,8,EGL_NONE};
 EGLConfig cfg;
 OK(eglChooseConfig(d,attrs,&cfg,1,&count)&&count==1);
 EGLint size[]={EGL_WIDTH,32,EGL_HEIGHT,32,EGL_NONE};
 EGLSurface s=eglCreatePbufferSurface(d,cfg,size);
 EGLint ctx[]={EGL_CONTEXT_CLIENT_VERSION,2,EGL_NONE};
 EGLContext c=eglCreateContext(d,cfg,EGL_NO_CONTEXT,ctx);
 OK(c!=EGL_NO_CONTEXT&&s!=EGL_NO_SURFACE&&eglMakeCurrent(d,s,s,c));
 printf("RENDERER %s\n",glGetString(GL_RENDERER));
 unsigned char buf[32*32*4];
 for(int i=0;i<2;i++){
  glClearColor(1-i,i,0,1);glClear(GL_COLOR_BUFFER_BIT);
  glReadPixels(0,0,32,32,GL_RGBA,GL_UNSIGNED_BYTE,buf);
  OK(glGetError()==GL_NO_ERROR);
  for(int j=0;j<sizeof(buf);j+=4)OK(buf[j]==255*(1-i)&&buf[j+1]==255*i&&buf[j+2]==0);
  printf("READBACK %d 1024\n",i);
 }
 OK(eglMakeCurrent(d,EGL_NO_SURFACE,EGL_NO_SURFACE,EGL_NO_CONTEXT));
 OK(eglDestroyContext(d,c)&&eglDestroySurface(d,s)&&eglTerminate(d));
 return 0;
}