using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

// Makes a dirty ESE database for testing a log replay: phase 1 builds and
// closes cleanly, phase 2 attaches, changes rows, commits, and is killed.
static class G {
    const string D = "esent.dll";
    [DllImport(D, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int JetCreateInstanceW(out IntPtr i, string n);
    [DllImport(D, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int JetSetSystemParameterW(ref IntPtr i, IntPtr s, uint id, IntPtr l, string sz);
    [DllImport(D, ExactSpelling = true)] static extern int JetInit(ref IntPtr i);
    [DllImport(D, ExactSpelling = true)] static extern int JetTerm(IntPtr i);
    [DllImport(D, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int JetBeginSessionW(IntPtr i, out IntPtr s, string u, string p);
    [DllImport(D, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int JetCreateDatabaseW(IntPtr s, string f, string c, out uint db, uint g);
    [DllImport(D, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int JetAttachDatabaseW(IntPtr s, string f, uint g);
    [DllImport(D, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int JetOpenDatabaseW(IntPtr s, string f, string c, out uint db, uint g);
    [DllImport(D, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int JetDeleteTableW(IntPtr s, uint db, string n);
    [DllImport(D, ExactSpelling = true)] static extern int JetRollback(IntPtr s, uint g);
    [DllImport(D, ExactSpelling = true)] static extern int JetResizeDatabase(IntPtr s, uint db, uint cpgTarget, out uint cpgActual, uint grbit);
    [DllImport(D, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int JetDeleteIndexW(IntPtr s, IntPtr t, string n);
    [DllImport(D, ExactSpelling = true)] static extern int JetBeginTransaction(IntPtr s);
    [DllImport(D, ExactSpelling = true)] static extern int JetCommitTransaction(IntPtr s, uint g);
    [DllImport(D, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int JetCreateTableW(IntPtr s, uint db, string n, int pages, int dens, out IntPtr t);
    [DllImport(D, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int JetOpenTableW(IntPtr s, uint db, string n, IntPtr p, uint cb, uint g, out IntPtr t);
    [DllImport(D, ExactSpelling = true)] static extern int JetCloseTable(IntPtr s, IntPtr t);
    [StructLayout(LayoutKind.Sequential)] struct COLDEF { public uint cb; public uint columnid; public uint coltyp; public ushort country; public ushort langid; public ushort cp; public ushort collate; public uint cbMax; public uint grbit; }
    [DllImport(D, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int JetAddColumnW(IntPtr s, IntPtr t, string n, ref COLDEF d, byte[] def, uint cbdef, out uint id);
    [DllImport(D, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int JetCreateIndexW(IntPtr s, IntPtr t, string n, uint g, string key, uint cbKey, uint dens);
    [DllImport(D, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int JetGetTableColumnInfoW(IntPtr s, IntPtr t, string n, ref COLDEF d, uint cb, uint level);
    [DllImport(D, ExactSpelling = true)] static extern int JetPrepareUpdate(IntPtr s, IntPtr t, uint p);
    [DllImport(D, ExactSpelling = true)] static extern int JetSetColumn(IntPtr s, IntPtr t, uint col, byte[] d, uint cb, uint g, IntPtr info);
    [DllImport(D, ExactSpelling = true)] static extern int JetUpdate(IntPtr s, IntPtr t, byte[] bm, uint cbbm, out uint act);
    [DllImport(D, ExactSpelling = true)] static extern int JetMakeKey(IntPtr s, IntPtr t, byte[] d, uint cb, uint g);
    [DllImport(D, ExactSpelling = true)] static extern int JetSeek(IntPtr s, IntPtr t, uint g);
    [DllImport(D, ExactSpelling = true)] static extern int JetDelete(IntPtr s, IntPtr t);
    [DllImport(D, ExactSpelling = true)] static extern int JetEscrowUpdate(IntPtr s, IntPtr t, uint col, byte[] d, uint cb, byte[] old, uint cbold, out uint act, uint g);

    static void Ok(int e, string what) { if (e < 0) { Console.WriteLine("ERR " + what + " " + e); Environment.Exit(2); } }
    static IntPtr inst; static IntPtr ses; static uint db; static IntPtr tab; static uint cKey, cVal, cCnt;

    static void Param(uint id, long n, string s = null) { Ok(JetSetSystemParameterW(ref inst, IntPtr.Zero, id, (IntPtr)n, s), "param " + id); }
    static void Start(string dir, int pageSize) {
        IntPtr nil = IntPtr.Zero; Ok(JetSetSystemParameterW(ref nil, IntPtr.Zero, 64, (IntPtr)pageSize, null), "pagesize");
        Ok(JetCreateInstanceW(out inst, "gen" + Guid.NewGuid().ToString("N")), "inst");
        Param(0, 0, dir + "\\"); Param(1, 0, dir + "\\"); Param(2, 0, dir + "\\"); Param(3, 0, "edb");
        Param(11, 512); Param(17, 0); Param(24, 64L << 20); Param(100, 1);
        Param(34, 0, "on");
        if (Environment.GetEnvironmentVariable("ESE_SHRINK") == "1") { Param(184, 3); }
        if (Environment.GetEnvironmentVariable("ESE_SMALL_CACHE") == "1") { Param(60, 16); Param(23, 24); Param(24, 128 << 10); }
        Ok(JetInit(ref inst), "init");
        Ok(JetBeginSessionW(inst, out ses, null, null), "session");
    }
    static string Key(int i) { return "profile/user/item-" + i.ToString("D6"); }
    static byte[] Val(int i, int len, char c) { var b = new byte[len]; for (int k = 0; k < len; k++) b[k] = (byte)(c + (i + k) % 20); return b; }
    static byte[] B(string s) { return Encoding.ASCII.GetBytes(s); }
    static void Insert(int i, int len) {
        Ok(JetPrepareUpdate(ses, tab, 0), "prep");
        var k = B(Key(i)); Ok(JetSetColumn(ses, tab, cKey, k, (uint)k.Length, 0, IntPtr.Zero), "setk");
        var v = Val(i, len, 'a'); Ok(JetSetColumn(ses, tab, cVal, v, (uint)v.Length, 0, IntPtr.Zero), "setv");
        uint a; Ok(JetUpdate(ses, tab, null, 0, out a), "upd");
    }
    static bool Seek(int i) {
        var k = B(Key(i)); Ok(JetMakeKey(ses, tab, k, (uint)k.Length, 1), "mk");
        return JetSeek(ses, tab, 1) == 0;
    }

    static uint Col(string n) { var d = new COLDEF(); Ok(JetGetTableColumnInfoW(ses, tab, n, ref d, (uint)Marshal.SizeOf(typeof(COLDEF)), 0), "colinfo"); return d.columnid; }
    // schema changes, big values, a table dropped, transactions rolled back
    static void Ddl() {
        // a new table with a long-value column
        Ok(JetBeginTransaction(ses), "bt");
        IntPtr t2; Ok(JetCreateTableW(ses, db, "t2", 1, 50, out t2), "createt2");
        var d = new COLDEF(); d.cb = (uint)Marshal.SizeOf(typeof(COLDEF)); d.coltyp = 10; d.cp = 1252; d.cbMax = 255; d.grbit = 4; uint ck2;
        Ok(JetAddColumnW(ses, t2, "k", ref d, null, 0, out ck2), "addk2");
        d = new COLDEF(); d.cb = (uint)Marshal.SizeOf(typeof(COLDEF)); d.coltyp = 11; d.grbit = 2; uint cb2; // long binary, tagged
        Ok(JetAddColumnW(ses, t2, "big", ref d, null, 0, out cb2), "addbig");
        string k2 = "+k\0\0"; Ok(JetCreateIndexW(ses, t2, "primary", 2, k2, (uint)(k2.Length * 2), 50), "index2");
        Ok(JetCommitTransaction(ses, 0), "c");
        for (int i = 0; i < 120; i++) {
            Ok(JetBeginTransaction(ses), "bt");
            Ok(JetPrepareUpdate(ses, t2, 0), "prep");
            var kk = B("big-" + i.ToString("D4")); Ok(JetSetColumn(ses, t2, ck2, kk, (uint)kk.Length, 0, IntPtr.Zero), "setk");
            var big = Val(i, 12000, 'a'); Ok(JetSetColumn(ses, t2, cb2, big, (uint)big.Length, 0, IntPtr.Zero), "setbig");
            uint x; Ok(JetUpdate(ses, t2, null, 0, out x), "upd");
            Ok(JetCommitTransaction(ses, 0), "c");
        }
        Ok(JetCloseTable(ses, t2), "closet2");
        // a secondary index on the first table (built from its rows)
        Ok(JetBeginTransaction(ses), "bt");
        string kv = "+v\0\0"; Ok(JetCreateIndexW(ses, tab, "byvalue", 0, kv, (uint)(kv.Length * 2), 50), "indexv");
        Ok(JetCommitTransaction(ses, 0), "c");
        // a table dropped
        Ok(JetBeginTransaction(ses), "bt");
        Ok(JetDeleteTableW(ses, db, "t3"), "droptable");
        Ok(JetCommitTransaction(ses, 0), "c");
        // rolled back: inserts and replaces
        Ok(JetBeginTransaction(ses), "bt");
        for (int i = 1; i < 2400; i += 122) Insert(i, 90);
        for (int i = 0; i < 2400; i += 100) { if (Seek(i)) { Ok(JetPrepareUpdate(ses, tab, 2), "prepR"); var v = Val(i, 140, 'Q'); Ok(JetSetColumn(ses, tab, cVal, v, (uint)v.Length, 0, IntPtr.Zero), "setv"); uint x; Ok(JetUpdate(ses, tab, null, 0, out x), "updR"); } }
        Ok(JetRollback(ses, 1), "rollback");
        // nested: the inner level rolled back, the outer committed
        Ok(JetBeginTransaction(ses), "bt");
        for (int i = 3; i < 2400; i += 194) Insert(i, 90);
        Ok(JetBeginTransaction(ses), "bt2");
        for (int i = 5; i < 2400; i += 202) Insert(i, 90);
        Ok(JetRollback(ses, 0), "rollback inner");
        Ok(JetCommitTransaction(ses, 0), "c");
        // a transaction left open
        Ok(JetBeginTransaction(ses), "bt");
        for (int i = 7; i < 2400; i += 226) Insert(i, 90);
    }
    // a table made big from the start, an index dropped, a big table dropped
    static void Ddl2() {
        Ok(JetBeginTransaction(ses), "bt");
        IntPtr tb; Ok(JetCreateTableW(ses, db, "t5", 40, 50, out tb), "createt5");
        var d = new COLDEF(); d.cb = (uint)Marshal.SizeOf(typeof(COLDEF)); d.coltyp = 10; d.cp = 1252; d.cbMax = 255; d.grbit = 4; uint ck;
        Ok(JetAddColumnW(ses, tb, "k", ref d, null, 0, out ck), "addk5");
        d = new COLDEF(); d.cb = (uint)Marshal.SizeOf(typeof(COLDEF)); d.coltyp = 9; d.cbMax = 255; uint cv;
        Ok(JetAddColumnW(ses, tb, "v", ref d, null, 0, out cv), "addv5");
        string k5 = "+k\0\0"; Ok(JetCreateIndexW(ses, tb, "primary", 2, k5, (uint)(k5.Length * 2), 50), "index5");
        string v5 = "+v\0\0"; Ok(JetCreateIndexW(ses, tb, "byv", 0, v5, (uint)(v5.Length * 2), 50), "indexv5");
        Ok(JetCommitTransaction(ses, 0), "c");
        for (int i = 0; i < 600; i++) {
            Ok(JetBeginTransaction(ses), "bt");
            Ok(JetPrepareUpdate(ses, tb, 0), "prep");
            var kk = B("five-" + i.ToString("D5")); Ok(JetSetColumn(ses, tb, ck, kk, (uint)kk.Length, 0, IntPtr.Zero), "setk");
            var vv = Val(i, 100, 'a'); Ok(JetSetColumn(ses, tb, cv, vv, (uint)vv.Length, 0, IntPtr.Zero), "setv");
            uint x; Ok(JetUpdate(ses, tb, null, 0, out x), "upd");
            Ok(JetCommitTransaction(ses, 0), "c");
        }
        // an index dropped
        Ok(JetBeginTransaction(ses), "bt");
        Ok(JetDeleteIndexW(ses, tb, "byv"), "dropindex");
        Ok(JetCommitTransaction(ses, 0), "c");
        Ok(JetCloseTable(ses, tb), "closet5");
        // the first table dropped, all its pages
        Ok(JetCloseTable(ses, tab), "closet");
        Ok(JetBeginTransaction(ses), "bt");
        Ok(JetDeleteTableW(ses, db, "t"), "droptable");
        Ok(JetCommitTransaction(ses, 0), "c");
    }
    // a table made very big from the start, then emptied row by row
    static void Ddl3() {
        Ok(JetBeginTransaction(ses), "bt");
        IntPtr tb; Ok(JetCreateTableW(ses, db, "t6", 200, 50, out tb), "createt6");
        var d = new COLDEF(); d.cb = (uint)Marshal.SizeOf(typeof(COLDEF)); d.coltyp = 10; d.cp = 1252; d.cbMax = 255; d.grbit = 4; uint ck;
        Ok(JetAddColumnW(ses, tb, "k", ref d, null, 0, out ck), "addk6");
        d = new COLDEF(); d.cb = (uint)Marshal.SizeOf(typeof(COLDEF)); d.coltyp = 9; d.cbMax = 255; uint cv;
        Ok(JetAddColumnW(ses, tb, "v", ref d, null, 0, out cv), "addv6");
        string k6 = "+k\0\0"; Ok(JetCreateIndexW(ses, tb, "primary", 2, k6, (uint)(k6.Length * 2), 50), "index6");
        Ok(JetCommitTransaction(ses, 0), "c");
        for (int i = 0; i < 900; i++) {
            Ok(JetBeginTransaction(ses), "bt");
            Ok(JetPrepareUpdate(ses, tb, 0), "prep");
            var kk = B("six-" + i.ToString("D5")); Ok(JetSetColumn(ses, tb, ck, kk, (uint)kk.Length, 0, IntPtr.Zero), "setk");
            var vv = Val(i, 100, 'a'); Ok(JetSetColumn(ses, tb, cv, vv, (uint)vv.Length, 0, IntPtr.Zero), "setv");
            uint x; Ok(JetUpdate(ses, tb, null, 0, out x), "upd");
            Ok(JetCommitTransaction(ses, 0), "c");
        }
        // every row deleted, then a moment for the version cleanup to merge the pages away
        for (int i = 0; i < 900; i++) {
            Ok(JetBeginTransaction(ses), "bt");
            var kk = B("six-" + i.ToString("D5")); Ok(JetMakeKey(ses, tb, kk, (uint)kk.Length, 1), "mk");
            if (JetSeek(ses, tb, 1) == 0) Ok(JetDelete(ses, tb), "del");
            Ok(JetCommitTransaction(ses, 0), "c");
        }
        System.Threading.Thread.Sleep(20000);
        Ok(JetCloseTable(ses, tb), "closet6");
    }
    // a big transaction left open in a small cache: pages are written with its changes
    static void Stress() {
        Ok(JetBeginTransaction(ses), "bt");
        for (int i = 1; i < 2400; i += 2) Insert(i, 90);
        for (int i = 0; i < 2400; i += 6) { if (Seek(i)) { Ok(JetPrepareUpdate(ses, tab, 2), "prepR"); var v = Val(i, 140, 'Q'); Ok(JetSetColumn(ses, tab, cVal, v, (uint)v.Length, 0, IntPtr.Zero), "setv"); uint x; Ok(JetUpdate(ses, tab, null, 0, out x), "updR"); } }
        for (int i = 2; i < 2400; i += 10) { if (Seek(i)) Ok(JetDelete(ses, tab), "del"); }
        for (int i = 4; i < 2400; i += 20) { if (Seek(i)) { uint x; Ok(JetEscrowUpdate(ses, tab, cCnt, BitConverter.GetBytes(5), 4, null, 0, out x, 0), "escrow"); } }
        // a committed one after, so that the log has a commit past the open work
        System.Threading.Thread.Sleep(3000);
    }
    static void Main(string[] a) {
        string dir = a[1]; int ps = int.Parse(a[2]); string file = dir + "\\data.edb";
        if (a[0] == "phase1") {
            Start(dir, ps);
            Ok(JetCreateDatabaseW(ses, file, null, out db, 0), "createdb");
            Ok(JetBeginTransaction(ses), "bt");
            Ok(JetCreateTableW(ses, db, "t", 1, 50, out tab), "createtable");
            var d = new COLDEF(); d.cb = (uint)Marshal.SizeOf(typeof(COLDEF));
            d.coltyp = 10; d.cp = 1252; d.cbMax = 255; d.grbit = 4; Ok(JetAddColumnW(ses, tab, "k", ref d, null, 0, out cKey), "addk");
            d = new COLDEF(); d.cb = (uint)Marshal.SizeOf(typeof(COLDEF)); d.coltyp = 9; d.cbMax = 255; Ok(JetAddColumnW(ses, tab, "v", ref d, null, 0, out cVal), "addv");
            d = new COLDEF(); d.cb = (uint)Marshal.SizeOf(typeof(COLDEF)); d.coltyp = 4; d.grbit = 0x1 | 0x800; Ok(JetAddColumnW(ses, tab, "n", ref d, new byte[4], 4, out cCnt), "addn");
            string key = "+k\0\0"; Ok(JetCreateIndexW(ses, tab, "primary", 2, key, uint.Parse(a[3]), 50), "index");
            Ok(JetCommitTransaction(ses, 0), "commit");
            for (int i = 0; i < 2400; i += 2) { Ok(JetBeginTransaction(ses), "bt"); Insert(i, 90); Ok(JetCommitTransaction(ses, 0), "c"); }
            Ok(JetCloseTable(ses, tab), "close");
            // a small table the ddl mode drops
            Ok(JetBeginTransaction(ses), "bt");
            IntPtr t3; Ok(JetCreateTableW(ses, db, "t3", 1, 50, out t3), "createt3");
            var d3 = new COLDEF(); d3.cb = (uint)Marshal.SizeOf(typeof(COLDEF)); d3.coltyp = 10; d3.cp = 1252; d3.cbMax = 255; d3.grbit = 4;
            uint c3; Ok(JetAddColumnW(ses, t3, "k", ref d3, null, 0, out c3), "addk3");
            string key3 = "+k\0\0"; Ok(JetCreateIndexW(ses, t3, "primary", 2, key3, (uint)(key3.Length * 2), 50), "index3");
            for (int i = 0; i < 50; i++) { Ok(JetPrepareUpdate(ses, t3, 0), "prep3"); var kk = B("small-" + i.ToString("D3")); Ok(JetSetColumn(ses, t3, c3, kk, (uint)kk.Length, 0, IntPtr.Zero), "setk3"); uint a3; Ok(JetUpdate(ses, t3, null, 0, out a3), "upd3"); }
            Ok(JetCloseTable(ses, t3), "close3");
            Ok(JetCommitTransaction(ses, 0), "c3");
            Ok(JetTerm(inst), "term");
            Console.WriteLine("phase1 ok");
        } else {
            Start(dir, ps);
            Ok(JetAttachDatabaseW(ses, file, 0), "attach");
            Ok(JetOpenDatabaseW(ses, file, null, out db, 0), "opendb");
            Ok(JetOpenTableW(ses, db, "t", IntPtr.Zero, 0, 0, out tab), "opentable");
            cKey = Col("k"); cVal = Col("v"); cCnt = Col("n");
            if (a.Length > 4 && a[4] == "shrink") {
                // most rows gone, then the file asked to shrink: pages are moved
                for (int i = 0; i < 2400; i += 2) { if (i % 10 == 0) continue; Ok(JetBeginTransaction(ses), "bt"); if (Seek(i)) Ok(JetDelete(ses, tab), "del"); Ok(JetCommitTransaction(ses, 0), "c"); }
                System.Threading.Thread.Sleep(15000);
                uint got; int e = JetResizeDatabase(ses, db, 0, out got, 2); Console.WriteLine("resize " + e + " -> " + got);
                System.Threading.Thread.Sleep(10000);
                Console.WriteLine("phase2 done, killing");
                Process.GetCurrentProcess().Kill();
            }
            if (a.Length > 4 && a[4] == "ddl3") {
                Ddl3();
                Console.WriteLine("phase2 done, killing");
                Process.GetCurrentProcess().Kill();
            }
            if (a.Length > 4 && a[4] == "stress") {
                Stress();
                Console.WriteLine("phase2 done, killing");
                Process.GetCurrentProcess().Kill();
            }
            if (a.Length > 4 && a[4] == "ddl2") {
                Ddl2();
                Console.WriteLine("phase2 done, killing");
                Process.GetCurrentProcess().Kill();
            }
            if (a.Length > 4 && a[4] == "ddl") {
                Ddl(); 
                Console.WriteLine("phase2 done, killing");
                Process.GetCurrentProcess().Kill();
            }
            bool light = a.Length > 4 && a[4] == "light";
            bool merge = a.Length > 4 && a[4] == "merge";
            if (merge) {
                // delete whole runs of rows so that pages empty and are merged
                for (int i = 200; i < 1800; i += 2) { Ok(JetBeginTransaction(ses), "bt"); if (Seek(i)) Ok(JetDelete(ses, tab), "del"); Ok(JetCommitTransaction(ses, 0), "c"); }
                for (int i = 2000; i < 2300; i += 2) { Ok(JetBeginTransaction(ses), "bt"); if (Seek(i)) Ok(JetDelete(ses, tab), "del"); Ok(JetCommitTransaction(ses, 0), "c"); }
                System.Threading.Thread.Sleep(15000); // the version cleanup does the merges
                Console.WriteLine("phase2 done, killing");
                Process.GetCurrentProcess().Kill();
            }
            int step = light ? 12 : 2;
            // inserts between existing rows (splits when heavy), updates (same and other length), deletes, counters
            for (int i = 1; i < 2400; i += step) { Ok(JetBeginTransaction(ses), "bt"); Insert(i, 90); Ok(JetCommitTransaction(ses, 0), "c"); }
            for (int i = 0; i < 2400; i += 20) { Ok(JetBeginTransaction(ses), "bt"); if (Seek(i)) { Ok(JetPrepareUpdate(ses, tab, 2), "prepR"); var v = Val(i, (i % 40 == 0) ? 90 : 140, 'A'); Ok(JetSetColumn(ses, tab, cVal, v, (uint)v.Length, 0, IntPtr.Zero), "setv"); uint x; Ok(JetUpdate(ses, tab, null, 0, out x), "updR"); } Ok(JetCommitTransaction(ses, 0), "c"); }
            for (int i = 0; i < 2400; i += 30) { Ok(JetBeginTransaction(ses), "bt"); if (Seek(i)) Ok(JetDelete(ses, tab), "del"); Ok(JetCommitTransaction(ses, 0), "c"); }
            // the same keys again (a flag-delete undone), with other data
            for (int i = 0; i < 2400; i += 90) { Ok(JetBeginTransaction(ses), "bt"); if (!Seek(i)) Insert(i, 110); Ok(JetCommitTransaction(ses, 0), "c"); }
            for (int i = 1; i < 2400; i += 50) { Ok(JetBeginTransaction(ses), "bt"); if (Seek(i)) { uint x; Ok(JetEscrowUpdate(ses, tab, cCnt, BitConverter.GetBytes(3), 4, null, 0, out x, 0), "escrow"); } Ok(JetCommitTransaction(ses, 0), "c"); }
            // a transaction left open
            Ok(JetBeginTransaction(ses), "bt"); if (Seek(10)) { Ok(JetPrepareUpdate(ses, tab, 2), "prepR"); var v = Val(10, 120, 'Z'); Ok(JetSetColumn(ses, tab, cVal, v, (uint)v.Length, 0, IntPtr.Zero), "setv"); uint x; Ok(JetUpdate(ses, tab, null, 0, out x), "updR"); }
            Console.WriteLine("phase2 done, killing");
            Process.GetCurrentProcess().Kill();
        }
    }
}
