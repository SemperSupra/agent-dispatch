package org.example.m2test;
import android.app.Service;
import android.content.Intent;
import android.os.*;
import android.util.Log;
public class Echo extends Service {
    private final Binder binder = new Binder() {
        protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
            if (code != 1 && code != 2) return super.onTransact(code, data, reply, flags);
            int pid = android.os.Process.myPid();
            if (code == 2) {
                Log.i("M2Trial","RETIRE pid="+pid);
                android.os.Process.killProcess(pid);
                return true;
            }
            int x = data.readInt();
            int caller = Binder.getCallingPid();
            Log.i("M2Trial","RX server="+pid+" client="+caller+" x="+x);
            reply.writeInt(pid);
            reply.writeInt(caller);
            reply.writeInt(3*x+7);
            return true;
        }
    };
    public IBinder onBind(Intent intent) {
        Log.i("M2Trial","PUBLISH pid="+android.os.Process.myPid());
        return binder;
    }
}
