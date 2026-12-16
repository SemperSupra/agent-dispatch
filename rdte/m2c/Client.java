package org.example.m2test;
import android.app.Activity;
import android.content.*;
import android.os.*;
import android.util.Log;
public class Client extends Activity implements ServiceConnection {
    private IBinder old;
    private int first;
    private boolean disconnected;
    static void event(String s){ Log.i("M2Trial",s); }
    protected void onCreate(Bundle b){
        super.onCreate(b);
        boolean missing=bindService(new Intent().setClassName(this,"org.example.m2test.Missing"),this,BIND_AUTO_CREATE);
        event("ABSENT "+missing);
        if (!missing) event("BIND "+bindService(new Intent(this,Echo.class),this,BIND_AUTO_CREATE));
    }
    public void onServiceDisconnected(ComponentName c){disconnected=true; event("DISCONNECT");}
    public void onServiceConnected(ComponentName c,IBinder remote) {
        Parcel in=Parcel.obtain(),out=Parcel.obtain();
        try {
            int client=android.os.Process.myPid();
            int x=old==null?17:31;
            if(old!=null){
                if(!disconnected||old.isBinderAlive())throw new IllegalStateException();
                try {old.transact(1,in,out,0); throw new IllegalStateException();}
                catch(DeadObjectException expected){event("STALE_DEAD");}
                in.setDataSize(0);in.setDataPosition(0);out.setDataSize(0);out.setDataPosition(0);
            }
            in.writeInt(x);
            if(!remote.transact(1,in,out,0))throw new IllegalStateException();
            int server=out.readInt(),caller=out.readInt(),y=out.readInt();
            if(server==client||caller!=client||y!=3*x+7||server==first)throw new IllegalStateException();
            event("REPLY server="+server+" client="+client+" y="+y);
            if(old==null){
                first=server;old=remote;
                remote.transact(2,in,null,IBinder.FLAG_ONEWAY);
            } else {
                unbindService(this);
                event("RECOVERED");
                finish();
            }
        } catch(Exception e){event("FAIL "+e);}
        finally{in.recycle();out.recycle();}
    }
}
