#!/usr/bin/env python3
"""Fact-only inventory of standard API and C++ type references, not semantics.
No vendor execution; no input-derived symbol strings in logs or receipts.
"""
import collections, json, os, pathlib, re, subprocess, sys, tempfile, unittest

STANDARD_APIS = {
    "allocation": {"malloc", "calloc", "realloc", "free", "posix_memalign"},
    "memory_operations": {"memcpy", "memmove", "memcmp", "memset"},
    "search_sort": {"qsort", "qsort_r", "bsearch", "lfind", "lsearch"},
    "event_wait": {"poll", "ppoll", "select", "pselect", "epoll_create", "epoll_create1", "epoll_ctl", "epoll_wait", "epoll_pwait"},
    "time_and_timers": {"clock_gettime", "gettimeofday", "nanosleep", "clock_nanosleep", "timer_create", "timer_settime", "timer_delete", "timerfd_create", "timerfd_settime", "timerfd_gettime"},
    "thread_synchronization": {"pthread_create", "pthread_join", "pthread_mutex_init", "pthread_mutex_lock", "pthread_mutex_trylock", "pthread_mutex_unlock", "pthread_cond_wait", "pthread_cond_timedwait", "pthread_cond_signal", "pthread_cond_broadcast", "pthread_rwlock_rdlock", "pthread_rwlock_wrlock", "pthread_rwlock_unlock", "sem_wait", "sem_post"},
    "socket_io": {"socket", "socketpair", "bind", "connect", "listen", "accept", "accept4", "send", "sendto", "sendmsg", "recv", "recvfrom", "recvmsg", "getsockopt", "setsockopt"},
    "file_io": {"open", "open64", "openat", "read", "write", "pread", "pwrite", "close", "fopen", "fclose", "fread", "fwrite"},
    "durability_operations": {"fsync", "fdatasync", "syncfs", "rename", "renameat", "renameat2"},
}
TYPE_NAMES = {
    "sequence": "vector|array|deque|list|forward_list",
    "ordered_associative": "map|multimap|set|multiset",
    "unordered_associative": "unordered_map|unordered_multimap|unordered_set|unordered_multiset",
    "queue_stack": "queue|priority_queue|stack",
    "sum_optional": "variant|optional",
    "text": "basic_string|basic_string_view",
    "callback": "function",
    "ownership": "shared_ptr|weak_ptr|unique_ptr",
}
ALGORITHM_NAMES = {"sort_search": "sort|stable_sort|partial_sort|binary_search|lower_bound|upper_bound|equal_range|find|find_if", "heap": "make_heap|push_heap|pop_heap|sort_heap"}
STD = r"(?<![A-Za-z0-9_:])std::(?:__cxx11::|__1::)?"
TYPES = {key: re.compile(STD + r"(?:" + names + r")\s*<") for key,names in TYPE_NAMES.items()}
ALGORITHMS = {key: re.compile(STD + r"(?:" + names + r")\s*(?:<|\()") for key,names in ALGORITHM_NAMES.items()}
MAX_NAMES=20000
MAX_OUTPUT=16*1024*1024
SAFE=re.compile(r"^[A-Za-z0-9_.$+@-]{1,512}$")


def classify(names):
    if len(names)>MAX_NAMES or any(not SAFE.fullmatch(n) for n in names):
        raise ValueError("symbol boundary")
    candidates=sorted(n for n in names if n.startswith("_Z"))
    texts=[]
    if candidates:
        result=subprocess.run(["c++filt","-n"],input=("\n".join(candidates)+"\n").encode("ascii"),capture_output=True,timeout=20,env={**os.environ,"LC_ALL":"C"})
        if result.returncode or result.stderr or len(result.stdout)>MAX_OUTPUT:
            raise ValueError("demangle boundary")
        texts=result.stdout.decode("utf-8","strict").splitlines()
        if len(texts)!=len(candidates):raise ValueError("demangle cardinality")
    demangled=[s for n,s in zip(candidates,texts) if n!=s]
    return {"symbolNames":len(names),"itaniumCandidates":len(candidates),"demangledNames":len(demangled),
            "standardApiNameCounts":{k:len(names&v) for k,v in STANDARD_APIS.items()},
            "standardTypeReferenceCounts":{k:sum(bool(p.search(s)) for s in demangled) for k,p in TYPES.items()},
            "standardAlgorithmReferenceCounts":{k:sum(bool(p.search(s)) for s in demangled) for k,p in ALGORITHMS.items()}}


def primitive_facts(path):
    from abi import metadata,symbols
    imp,exp,func,rows,skipped=symbols(metadata(path,"--dyn-syms"))
    return {"dynamicSymbolRows":rows,"skippedSymbolNames":skipped,
            "imports":classify(imp),"exportedFunctionNames":classify(func),
            "claim":"LEXICAL_REFERENCES_ONLY"}


class Controls(unittest.TestCase):
    def test_exact_api_sets(self):
        r=classify({"poll","malloc","pthread_mutex_lock","fsync","not_poll","polling"})
        self.assertEqual(r["standardApiNameCounts"]["event_wait"],1)
        self.assertEqual(r["standardApiNameCounts"]["allocation"],1)
        self.assertEqual(r["standardApiNameCounts"]["thread_synchronization"],1)
        self.assertEqual(r["standardApiNameCounts"]["durability_operations"],1)
        self.assertEqual(sum(r["standardTypeReferenceCounts"].values()),0)
    def test_symbol_boundary(self):
        for names in ({"bad\nname"},{"x"*513},{"x"+str(i) for i in range(MAX_NAMES+1)}):
            with self.assertRaises(ValueError):classify(names)
    def test_type_namespace_boundary(self):
        self.assertTrue(TYPES["ordered_associative"].search("f(std::map<int, int>)"))
        self.assertFalse(TYPES["ordered_associative"].search("f(notstd::map<int, int>)"))
        self.assertFalse(TYPES["ordered_associative"].search("f(example::std::map<int, int>)"))
        self.assertTrue(TYPES["unordered_associative"].search("f(std::__1::unordered_map<int, int>)"))
        self.assertTrue(ALGORITHMS["heap"].search("void std::make_heap<int*>(int*, int*)"))
    def test_empty_and_closed_output(self):
        r=classify(set());self.assertEqual(r["symbolNames"],0)
        r=classify({"opaque_synthetic_name","_Z3foov"})
        self.assertEqual(r["demangledNames"],1)
        self.assertNotIn("opaque_synthetic_name",json.dumps(r));self.assertNotIn("foo",json.dumps(r))
    def test_actual_compiled_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);source=p/"fixture.cc";out=p/"fixture.so"
            source.write_text('#include <vector>\n#include <map>\n#include <poll.h>\nstd::vector<int> vector_fixture(const std::vector<int>& x){return x;}\nstd::map<int,int> map_fixture(const std::map<int,int>& x){return x;}\nextern "C" int wait_fixture(struct pollfd* p){return poll(p,1,0);}\n')
            subprocess.run(["g++","-shared","-fPIC","-O0","-std=c++17",str(source),"-o",str(out)],check=True,capture_output=True,timeout=30)
            r=primitive_facts(out)
            self.assertEqual(r["imports"]["standardApiNameCounts"]["event_wait"],1)
            self.assertGreater(r["exportedFunctionNames"]["standardTypeReferenceCounts"]["sequence"],0)
            self.assertGreater(r["exportedFunctionNames"]["standardTypeReferenceCounts"]["ordered_associative"],0)
            self.assertNotIn("vector_fixture",json.dumps(r))


if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:unittest.main(argv=[sys.argv[0]])
    else:sys.exit(2)
