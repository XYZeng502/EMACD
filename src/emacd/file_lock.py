import os,time
LOCK_EX=2
def flock(handle,mode):
 if os.name!="nt":
  import fcntl
  return fcntl.flock(handle,mode)
 import msvcrt
 handle.seek(0,2)
 if handle.tell()==0:handle.write(b"0");handle.flush()
 while True:
  try:
   handle.seek(0);msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1);return
  except OSError:time.sleep(0.1)
