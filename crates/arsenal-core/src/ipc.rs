//! Локальный канал: named pipe (Windows) или Unix-сокет. Доступ только у текущего пользователя.

use std::io;

use tokio::io::{AsyncRead, AsyncWrite};

pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

pub use imp::{Listener, connect, endpoint};

#[cfg(windows)]
mod imp {
    use std::{ffi::c_void, io, os::windows::io::AsRawHandle, ptr, time::Duration};

    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_PIPE_BUSY, HANDLE, LocalFree},
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
                SE_KERNEL_OBJECT,
            },
            GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY,
            TOKEN_USER, TokenUser,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    unsafe fn sid_text(sid: PSID) -> io::Result<String> {
        unsafe {
            let mut text: *mut u16 = ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut text) == 0 {
                return Err(io::Error::last_os_error());
            }
            let n = (0..).take_while(|i| *text.add(*i) != 0).count();
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
            LocalFree(text.cast());
            Ok(sid)
        }
    }

    fn current_sid() -> io::Result<String> {
        unsafe {
            let mut token: HANDLE = ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut len = 0;
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut len);
            // u64 даёт выравнивание, нужное TOKEN_USER.
            let mut buf = vec![0u64; (len as usize).div_ceil(8)];
            let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len);
            let error = io::Error::last_os_error();
            CloseHandle(token);
            if ok == 0 {
                return Err(error);
            }
            sid_text((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid)
        }
    }

    /// Имена каналов общие для всех пользователей, поэтому в имя входит SID.
    pub fn endpoint(name: &str) -> io::Result<String> {
        Ok(format!(r"\\.\pipe\arsenal-{}-{name}", current_sid()?))
    }

    struct Descriptor(PSECURITY_DESCRIPTOR);
    unsafe impl Send for Descriptor {}
    unsafe impl Sync for Descriptor {}
    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0) };
        }
    }

    pub struct Listener {
        path: String,
        sd: Descriptor,
        next: NamedPipeServer,
    }

    fn create(path: &str, sd: &Descriptor, first: bool) -> io::Result<NamedPipeServer> {
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        unsafe {
            ServerOptions::new()
                // Если канал уже создан другим процессом, это ошибка, а не присоединение к нему.
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(path, (&raw mut attrs).cast::<c_void>())
        }
    }

    impl Listener {
        pub fn bind(path: &str) -> io::Result<Self> {
            // Владелец указан явно: у программы, запущенной от администратора, им стала бы группа.
            let sid = current_sid()?;
            let sddl: Vec<u16> = format!("O:{sid}D:P(A;;GA;;;{sid})").encode_utf16().chain(Some(0)).collect();
            let mut raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut raw, ptr::null_mut())
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let sd = Descriptor(raw);
            let next = create(path, &sd, true)?;
            Ok(Self { path: path.to_owned(), sd, next })
        }

        pub async fn accept(&mut self) -> io::Result<NamedPipeServer> {
            self.next.connect().await?;
            let fresh = create(&self.path, &self.sd, false)?;
            Ok(std::mem::replace(&mut self.next, fresh))
        }
    }

    /// Канал с нашим именем мог заранее создать другой пользователь: ему нельзя ни доверять, ни отправлять пароли.
    fn check_owner(pipe: &NamedPipeClient) -> io::Result<()> {
        let (mut owner, mut raw): (PSID, PSECURITY_DESCRIPTOR) = (ptr::null_mut(), ptr::null_mut());
        let code = unsafe {
            GetSecurityInfo(
                pipe.as_raw_handle(),
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut raw,
            )
        };
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let _sd = Descriptor(raw);
        if unsafe { sid_text(owner) }? != current_sid()? {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "канал принадлежит другому пользователю"));
        }
        Ok(())
    }

    pub async fn connect(path: &str) -> io::Result<NamedPipeClient> {
        for _ in 0..50 {
            match ClientOptions::new().open(path) {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                other => return other.and_then(|p| check_owner(&p).map(|()| p)),
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

#[cfg(unix)]
mod imp {
    use std::{
        fs, io,
        os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        path::{Path, PathBuf},
    };

    use tokio::net::{UnixListener, UnixStream};

    fn uid() -> u32 {
        unsafe { libc::geteuid() }
    }

    pub fn endpoint(name: &str) -> io::Result<String> {
        let dir = match std::env::var_os("XDG_RUNTIME_DIR") {
            Some(d) if !d.is_empty() => PathBuf::from(d).join("arsenal"),
            _ => private_tmp().unwrap_or_else(|| PathBuf::from(format!("/tmp/arsenal-{}", uid()))),
        };
        Ok(dir.join(format!("{name}.sock")).to_string_lossy().into_owned())
    }

    /// На macOS у каждого пользователя своя временная папка (`/var/folders/…/T/`), закрытая для остальных.
    /// В общей `/tmp` папку `arsenal-<uid>` мог бы заранее занять другой пользователь, и приложение
    /// не запустилось бы. Путь должен остаться коротким: имя Unix-сокета ограничено ~104 байтами.
    fn private_tmp() -> Option<PathBuf> {
        if !cfg!(target_os = "macos") {
            return None;
        }
        let dir = PathBuf::from(std::env::var_os("TMPDIR").filter(|d| !d.is_empty())?);
        let meta = fs::symlink_metadata(&dir).ok()?;
        let private = meta.is_dir() && meta.uid() == uid() && meta.mode() & 0o077 == 0;
        let dir = dir.join("arsenal");
        (private && dir.as_os_str().len() <= 70).then_some(dir)
    }

    /// Папку в /tmp мог заранее создать другой пользователь.
    fn check_dir(socket: &Path) -> io::Result<()> {
        let meta = fs::symlink_metadata(socket.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o077 != 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "небезопасная папка сокета"));
        }
        Ok(())
    }

    pub struct Listener {
        path: PathBuf,
        inner: UnixListener,
    }

    impl Listener {
        pub fn bind(path: &str) -> io::Result<Self> {
            let path = PathBuf::from(path);
            let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
            match fs::DirBuilder::new().mode(0o700).create(dir) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
            check_dir(&path)?;
            if path.exists() {
                if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                    return Err(io::ErrorKind::AddrInUse.into());
                }
                fs::remove_file(&path)?;
            }
            let inner = UnixListener::bind(&path)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            Ok(Self { path, inner })
        }

        pub async fn accept(&mut self) -> io::Result<UnixStream> {
            loop {
                let (s, _) = self.inner.accept().await?;
                if s.peer_cred()?.uid() == uid() {
                    return Ok(s);
                }
            }
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    pub async fn connect(path: &str) -> io::Result<UnixStream> {
        check_dir(Path::new(path))?;
        let s = UnixStream::connect(path).await?;
        if s.peer_cred()?.uid() != uid() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "канал принадлежит другому пользователю"));
        }
        Ok(s)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    /// Настоящий чужой сервер: тест выполняется от root в контейнере и отдаёт сокет другому пользователю.
    #[tokio::test]
    async fn foreign_socket_is_refused() {
        let dir = std::env::temp_dir().join(format!("arsenal-ipc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("s.sock");
        let _listener = super::Listener::bind(path.to_str().unwrap()).unwrap();
        assert!(super::connect(path.to_str().unwrap()).await.is_ok());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(super::connect(path.to_str().unwrap()).await.is_err(), "папка открыта другим");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        if std::os::unix::fs::chown(&dir, Some(65534), None).is_ok() {
            assert!(super::connect(path.to_str().unwrap()).await.is_err(), "папка чужая");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Читает кадр «длина u32 BE + данные» с ограничением размера. `None` — соединение закрыто.
pub async fn read_frame<S: AsyncRead + Unpin + ?Sized>(s: &mut S, max: usize) -> io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt;
    let mut len = [0u8; 4];
    match s.read_exact(&mut len).await {
        Err(e) if matches!(e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe) => return Ok(None),
        other => other?,
    };
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "слишком большой кадр"));
    }
    let mut buf = vec![0; len];
    s.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

pub async fn write_frame<S: AsyncWrite + Unpin + ?Sized>(s: &mut S, data: &[u8]) -> io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut out = Vec::with_capacity(data.len() + 4);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    s.write_all(&out).await?;
    s.flush().await
}
