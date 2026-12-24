//! Minimal SQLCipher binding: one keyed connection and parameterized text queries.
use std::{
    ffi::{c_char, c_int, c_void, CStr},
    ptr, slice,
};

const OK: c_int = 0;
const ROW: c_int = 100;
const DONE: c_int = 101;
const OPEN_READWRITE_CREATE: c_int = 0x2 | 0x4;
const KEY_LENGTH: c_int = 32;

type Db = *mut c_void;
extern "C" {
    fn sqlite3_open_v2(path: *const c_char, db: *mut Db, flags: c_int, vfs: *const c_char)
        -> c_int;
    fn sqlite3_key(db: Db, key: *const u8, n: c_int) -> c_int;
    fn sqlite3_close(db: Db) -> c_int;
    fn sqlite3_prepare_v2(
        db: Db,
        sql: *const c_char,
        n: c_int,
        stmt: *mut Db,
        tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_finalize(s: Db) -> c_int;
    fn sqlite3_bind_text(
        s: Db,
        i: c_int,
        t: *const u8,
        n: c_int,
        destructor: Option<extern "C" fn(Db)>,
    ) -> c_int;
    fn sqlite3_step(s: Db) -> c_int;
    fn sqlite3_column_count(s: Db) -> c_int;
    fn sqlite3_column_text(s: Db, i: c_int) -> *const u8;
    fn sqlite3_column_bytes(s: Db, i: c_int) -> c_int;
}

pub(super) struct Database(Db);

impl Drop for Database {
    fn drop(&mut self) {
        unsafe {
            sqlite3_close(self.0);
        }
    }
}

struct Statement(Db);
impl Drop for Statement {
    fn drop(&mut self) {
        unsafe {
            sqlite3_finalize(self.0);
        }
    }
}

impl Database {
    /// # Safety
    /// `key` must point to 32 readable bytes.
    pub(super) unsafe fn open(path: &CStr, key: *const u8) -> Option<Self> {
        let mut db = ptr::null_mut();
        let status = sqlite3_open_v2(path.as_ptr(), &mut db, OPEN_READWRITE_CREATE, ptr::null());
        if db.is_null() {
            return None;
        }
        // SQLite returns a handle to close even when opening fails.
        let database = Self(db);
        (status == OK && sqlite3_key(db, key, KEY_LENGTH) == OK).then_some(database)
    }

    /// Runs one statement and returns its rows as text, with NULL as an empty string.
    pub(super) fn query(&self, sql: &str, args: &[&str]) -> Result<Vec<Vec<String>>, ()> {
        let mut stmt = ptr::null_mut();
        unsafe {
            if sqlite3_prepare_v2(
                self.0,
                sql.as_ptr().cast(),
                sql.len() as i32,
                &mut stmt,
                ptr::null_mut(),
            ) != OK
            {
                return Err(());
            }
            let s = Statement(stmt);
            for (i, arg) in args.iter().enumerate() {
                if sqlite3_bind_text(s.0, i as i32 + 1, arg.as_ptr(), arg.len() as i32, None) != OK
                {
                    return Err(());
                }
            }
            let mut out = Vec::new();
            loop {
                match sqlite3_step(s.0) {
                    DONE => return Ok(out),
                    ROW => {
                        let mut row = Vec::new();
                        for i in 0..sqlite3_column_count(s.0) {
                            let data = sqlite3_column_text(s.0, i);
                            row.push(if data.is_null() {
                                String::new()
                            } else {
                                String::from_utf8_lossy(slice::from_raw_parts(
                                    data,
                                    sqlite3_column_bytes(s.0, i) as usize,
                                ))
                                .into_owned()
                            });
                        }
                        out.push(row);
                    }
                    _ => return Err(()),
                }
            }
        }
    }
}
