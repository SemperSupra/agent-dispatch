package test.ref;
import android.app.*;
import android.content.*;
import android.os.*;
import android.util.Log;
import android.view.View;

public class Probe extends Activity implements ServiceConnection {
  private IBinder original;
  private int first;
  private volatile boolean died;
  public static class Provider extends Service {
    public IBinder onBind(Intent intent) {
      return new Binder(){
        protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
          if(code!=1) return super.onTransact(code,data,reply,flags);
          int nonce=data.readInt();
          reply.writeInt(nonce+7);
          reply.writeInt(android.os.Process.myPid());
          if(nonce==11) new Handler(Looper.getMainLooper()).postDelayed(
            ()->android.os.Process.killProcess(android.os.Process.myPid()),650);
          return true;
        }
      };
    }
  }
  public void onCreate(Bundle b){
    super.onCreate(b);
    View v=new View(this);
    v.setBackgroundColor(0xff16894f);
    setContentView(v);
    v.setOnClickListener(x->{v.setBackgroundColor(0xffcb4054);Log.i("RefProbe","SECOND_COLOR");});
    if(!bindService(new Intent(this,Provider.class),this,BIND_AUTO_CREATE)) throw new IllegalStateException();
  }
  int call(IBinder b,int n) throws RemoteException {
    Parcel p=Parcel.obtain(),r=Parcel.obtain();
    try {
      p.writeInt(n);
      if(!b.transact(1,p,r,0)||r.readInt()!=n+7) throw new IllegalStateException();
      return r.readInt();
    } finally {p.recycle();r.recycle();}
  }
  public void onServiceConnected(ComponentName name,IBinder b){
    try{
      if(original==null){
        original=b;
        b.linkToDeath(()->{died=true;Log.i("RefProbe","DEATH");},0);
        first=call(b,11);
        Log.i("RefProbe","FIRST "+first+" "+name.flattenToString());
      } else {
        if(!died||b==original||original.isBinderAlive()) throw new IllegalStateException();
        try {call(original,21);throw new IllegalStateException();}
        catch(DeadObjectException expected){Log.i("RefProbe","STALE");}
        int next=call(b,31);
        if(next==first)throw new IllegalStateException();
        Log.i("RefProbe","RECOVERY_OK "+next);
      }
    }catch(RemoteException e){throw new RuntimeException(e);}
  }
  public void onServiceDisconnected(ComponentName name){Log.i("RefProbe","DISCONNECT");unbindService(this);new Handler(Looper.getMainLooper()).postDelayed(()->{if(!bindService(new Intent(this,Provider.class),this,BIND_AUTO_CREATE))throw new IllegalStateException();},1500);}
}