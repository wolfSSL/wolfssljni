
# wolfSSL JSSE Provider and JNI Wrapper

This package provides Java support for the
[wolfSSL embedded SSL/TLS library](https://www.wolfssl.com/products/wolfssl/),
giving applications support for SSL/TLS up to the current
[TLS 1.3](https://www.wolfssl.com/tls13) protocol level.
It contains both a wolfSSL **JSSE** (Java Secure Socket Extension) provider,
called **wolfJSSE**, and a thin JNI-based interface that wraps the native C
library.

wolfSSL also provides a **JCE** (Java Cryptography Extension) provider that
wraps native wolfCrypt. This can be found in a separate repository, located
[here](https://github.com/wolfSSL/wolfcrypt-jni).

## Why use wolfJSSE?

This interface gives Java applications access to all the benefits of using
wolfSSL, including current SSL/TLS standards up to
[TLS 1.3](https://www.wolfssl.com/tls13),
[FIPS 140-2 and 140-3](https://www.wolfssl.com/license/fips/) support,
performance optimizations, hardware cryptography support,
[commercial support](https://www.wolfssl.com/products/support-and-maintenance/),
and more!

## User Manual

The wolfSSL JNI/JSSE Manual is available on the wolfSSL website:
[wolfSSL JNI Manual](https://www.wolfssl.com/documentation/manuals/wolfssljni/).

For additional build instructions and more detailed comments, please reference
the manual.

## Building

wolfJSSE currently supports compilation on the following platforms:
- Linux/Unix
- Mac OSX
- [Windows (Visual Studio)](./IDE/WIN/README.md)
- Android Studio
- Android AOSP

To build wolfJSSE on Windows using Visual Studio, please reference the
Windows [README.md](./IDE/WIN/README.md).

## Building Native wolfSSL (Dependency)

To compile the wolfSSL JNI wrapper and JSSE provider, first the native (C)
wolfSSL library must be compiled and installed.

To build wolfJSSE in Linux/Unix environments, first download, compile, and
install wolfSSL. wolfSSL can be downloaded from the wolfSSL
[download page](https://www.wolfssl.com/download/) or cloned from
[GitHub](https://github.com/wolfssl/wolfssl).

```
$ unzip wolfssl-X.X.X.zip
$ cd wolfssl-X.X.X
$ ./configure --enable-jni
$ make check
$ sudo make install
```

If building a wolfSSL FIPS or FIPS Ready release bundle, additional
configure options may be required. Reference the wolfSSL Manual and build
documentation for exact build instructions.

## Building and testing with make/ant

wolfSSL JNI/JSSE's ant build is the most stable and well-tested. Newer support
for building with Maven has also been added. See section below for instructions
on building with Maven.

The `Makefile` compiles the native JNI shared library
(`libwolfssljni.so`/`libwolfssljni.dylib`) and invokes `ant` to build the Java
sources. It will auto-detect `JAVA_HOME` if not already set. To explicitly
specify a Java installation, set `JAVA_HOME` before running `make`.

Make targets:
* **make** / **make build** - Compiles the native JNI library and Java sources (JAR)
* **make check**            - Builds and runs JUnit tests (requires `JUNIT_HOME`)
* **make native**           - Compiles only the native JNI shared library
* **make clean**            - Cleans all Java and native artifacts
* **make clean-native**     - Cleans only native artifacts (`.o`, `.d`, shared lib)
* **make install**          - Installs shared library and JARs
* **make uninstall**        - Removes installed files

Ant-only targets are also available:
* **ant build (ant)** - Only builds the JAR
* **ant test**        - Builds and runs tests (requires JUNIT setup)
* **ant examples**    - Builds examples
* **ant clean**       - Cleans Java artifacts
* **ant cleanjni**    - Cleans native artifacts

To build wolfJSSE:

```
$ cd wolfssljni
$ export JUNIT_HOME=/path/to/junit/jars
$ make build
$ make check
```

Custom wolfSSL installation directories and library names can be passed to
`make`:

```
$ make WOLFSSL_INSTALL_DIR=/path/to/wolfssl WOLFSSL_LIBNAME=wolfssljsse
```

Set `V=1` to see the full compiler commands:

```
$ make V=1
```

Set `ENABLE_PATCHES=1` to automatically detect and enable JNI code that
depends on wolfSSL pull request patches (`WOLFSSL_PR*_PATCH_APPLIED` defines).
This enables functionality and test coverage for features added since the last
official wolfSSL build.

**Note:** this requires a recent build of wolfSSL with the PR included, often 
newer than the latest tagged release.

```
$ make ENABLE_PATCHES=1
```

To compile and run the examples, use the `ant examples` target:

```
$ ant examples
```

Then, run the examples from the root directory using the provided wrapper
scripts:

```
$ ./examples/provider/ServerJSSE.sh
$ ./examples/provider/ClientJSSE.sh
```

### java.sh Script

The `java.sh` script is a convenience wrapper around the Makefile that compiles
the native JNI sources into a shared library named either `libwolfssljni.so`
(Linux/Unix) or `libwolfssljni.dylib` (MacOS). It invokes `make clean-native`
followed by `make native`, performing a clean rebuild of the native library each
time.

The script accepts two optional arguments:

1. **wolfSSL installation directory** (default: `/usr/local`) - should match
   the directory set at wolfSSL `./configure --prefix=<DIR>`.
2. **wolfSSL library name** (default: `wolfssl`) - useful if a non-standard
   library name has been used, for example via `./configure --with-libsuffix`.

For example, if wolfSSL was configured with `--with-libsuffix=jsse`, then
this script could be called like so using the default installation
path of `/usr/local`:

```
java.sh /usr/local wolfssljsse
```

`CFLAGS` can be set in the environment prior to running the script:

```
CFLAGS=-DWOLFJNI_USE_IO_SELECT java.sh
```

## Building with Maven

wolfJSSE supports building and packaging with Maven, for those projects that
are already set up to use and consume Maven packages.

wolfJSSE's Maven build configuration is defined in the included `pom.xml`.

First, compile the native JNI shared library (libwolfssljni.so/dylib). This
will create the native JNI shared library under the `./lib` directory:

```
$ make native
```

Compile the Java sources, where Maven will place the compiled `.class` files
under the `./target/classes` directory:

```
$ mvn compile
```

Compile and run JUnit tests using:

```
$ mvn test
```

Package up the wolfSSL JNI/JSSE JAR file using the following command. This will
run the JUnit tests then create a `.jar` file located under the `./target`
directory, similar to `target/wolfssl-jsse-X.X.X-SNAPSHOT.jar`:

```
$ mvn package
```

To build the Javadoc API reference for wolfSSL JNI/JSSE run the following. This
will generate Javadoc HTML under the `./docs/apidocs` directory:

```
$ mvn javadoc:javadoc
```

To install the wolfSSL JNI/JSSE JAR file, run the following. This will install
the JAR into the local Maven repository:

```
$ mvn install
```

The local Maven repository installation location will be similar to:

```
~/.m2/repository/com/wolfssl/wolfssl-jsse/X.X.X-SNAPSHOT/wolfssl-jsse-X.X.X-SNAPSHOT.jar
```

The wolfSSL JNI shared library (`libwolfssljni.so/dylib`) will need to be
"installed" by being placed on your native
library search path. For example, copied into `/usr/local/lib`, `/usr/lib`,
or other location. Alternatively, append the `./lib` directory to your native
library search path by exporting `LD_LIBRARY_PATH` (Linux) or
`DYLD_LIBRARY_PATH` (OSX):

```
$ export LD_LIBRARY_PATH=$LD_LIBRARY_PATH:/path/to/wolfssljni/lib
```

After wolfSSL JNI/JSSE has been installed into the local Maven repository,
an application can include this as a dependency in the application's
`pom.xml` file, similar to:

```
<project ...>
    ...
    <dependencies>
        <dependency>
            <groupId>com.wolfssl</groupId>
            <artifactId>wolfssl-jsse</artifactId>
            <version>1.19.0-SNAPSHOT</version>
        </dependency>
    </dependencies>
    ...
</project>
```

## Java 9+ Module Support (JPMS)

wolfSSL JNI/JSSE supports the Java Platform Module System (JPMS) introduced in
Java 9. This allows the library to be used with `jlink` to create custom Java
runtimes.

### How It Works

The build system uses conditional compilation to include module support only
when building with Java 9 or later:

| JDK Used to Build | Resulting JAR |
| --- | --- |
| Java 8 | Standard JAR (classpath only) |
| Java 9+ | Modular JAR (works with both classpath and module path) |

When building with Java 9+, a `module-info.class` is included in the JAR that:
- Declares the module as `com.wolfssl`
- Exports `com.wolfssl` and `com.wolfssl.provider.jsse` packages
- Registers `WolfSSLProvider` as a `java.security.Provider` service

### Building a Modular JAR

To build a modular JAR, simply use Java 9 or later when building. Both Ant and
Maven builds support automatic module-info compilation.

**Using Ant:**

```
$ export JAVA_HOME=/path/to/jdk11   # or any JDK 9+
$ make build
```

**Using Maven:**

```
$ export JAVA_HOME=/path/to/jdk11   # or any JDK 9+
$ make native
$ mvn package
```

Maven uses a profile (`java9-module`) that automatically activates on Java 9+
to compile and include `module-info.class` in the JAR.

You can verify module support with:

```
$ jar --describe-module --file=lib/wolfssl-jsse.jar
com.wolfssl jar:file:///path/to/lib/wolfssl-jsse.jar/!module-info.class
exports com.wolfssl
exports com.wolfssl.provider.jsse
requires java.logging
provides java.security.Provider with com.wolfssl.provider.jsse.WolfSSLProvider
```

### Using with jlink

Once built with Java 9+, the JAR can be used with `jlink` to create custom
Java runtimes:

```
$ jlink \
    --module-path lib/wolfssl-jsse.jar \
    --add-modules com.wolfssl \
    --output custom-runtime \
    --no-header-files \
    --no-man-pages
```

This creates a minimal Java runtime with wolfJSSE included, which can be
deployed independently.

### Java 8 Compatibility

Java 8 users can still build and use wolfSSL JNI/JSSE normally. When building
with Java 8, the `module-info.java` is automatically excluded from compilation,
and the resulting JAR works as a standard classpath JAR.

## Examples

Examples of using wolfssljni can be found in the `./examples` subdirectory.
See [examples/README.md](./examples/README.md) for more details.

Examples of using the wolfJSSE provider can be found in the `./examples/provider`
subdirectory. See [examples/provider/README.md](./examples/provider/README.md)
for more details.

Example certificates and keys are included in this bundle. These should only
be used for testing and prototyping. Example certificates included here are
duplicates of the ones that ship with standard wolfSSL. If needed, certificates
can be easily updated from an existing wolfSSL directory by using the script
**examples/certs/update-certs.sh**. This should be run from the examples/certs
directory and given one argument which is the path to a wolfSSL certs directory.

## Debugging

wolfSSL JNI/JSSE supports several System properties for enabling debug
logging. The table below describes the currently-supported debug properties
and what each enables.

| System Property | Default | To Enable | Description |
| --- | --- | --- | --- |
| wolfssl.debug | "false" | "true" | Enables native wolfSSL debug logging |
| wolfssljni.debug | "false" | "true" | Enables wolfJNI debug logging |
| wolfjsse.debug | "false" | "true | Enables wolfJSSE debug logging |
| wolfjsse.debugFormat | | "JSON" | Switches debug output format |
| wolfsslengine.debug | "false" | "true" | Enables SSLEngine debug logging |
| wolfsslengine.io.debug | "false" | "true" | Enables SSLEngine I/O bytes log |

Native wolfSSL logging (`wolfssl.debug`) will only output messages if
native wolfSSL has been configured with `--enable-debug`.

These System properties can be defined at runtime, ie:

```
java -Dwolfjsse.debug=true App
```

Or these system properties can also be set programmatically at runtime, ie:

```
System.setProperty("wolfjsse.debug", "true");
System.setProperty("wolfsslengine.debug", "true);
```

If wolfSSL JNI/JSSE debug System properties are changed at runtime after
the WolfSSLDebug class has already been initialized/used, applications need
to refresh the debug property values inside the WolfSSLDebug class. To do so,
after setting System properties, call:

```
WolfSSLDebug.refreshDebugFlags()
```

JDK debug logging can be enabled using the `-Djavax.net.debug=all` option.

### JSON Log Message Format

Debug messages can be output in JSON format for consumption by tools such as
DataDog. Setting the following System property to "JSON" will cause all debug
messages to print in JSON instead of the default text output:

```
System.setProperty("wolfjsse.debugFormat", "JSON");
```

This can also be specified at runtime on the command line like so:

```
-Dwolfjsse.debug=true -Dwolfjsse.debugFormat=JSON
```

Debug messages will look similar to the following when output in JSON format:

```
{
    "@timestamp": "2025-04-05 11:13:07.193",
    "level": "INFO",
    "logger_name": "wolfJSSE",
    "message": "[ WolfSSLTrustManager] entered engineInit()",
    "thread_name": "main",:
    "thread_id": "1"
}
```

## Building for Android

wolfSSL JNI and JSSE can be built and used on the Android platform, either
at the application-level or installed inside a modified version of the
Android AOSP at the system-level.

### Android Application Level Usage

An example Android Studio application is included in this package, to show
users how they could include the wolfSSL native and wolfSSL JNI/JSSE sources
in an Android Studio application. For more details, see the Android Studio
project and README.md located in the [./IDE/Android](./IDE/Android) directory.

Using wolfJSSE at the application level will allow developers to register
wolfJSSE as a Security provider at the application scope. The application can
use the Java Security API for SSL/TLS operations which will then use the
underlying wolfJSSE provider (and subsequently native wolfSSL).

Applications can register the wolfJSSE provider using:

```
import com.wolfssl.provider.jsse.WolfSSLProvider;
...
Security.addProvider(new WolfSSLProvider());
```

To instead insert the WolfSSLProvider as the top priority provider, or at
a specified index (note: indexing starts at 1):

```
import com.wolfssl.provider.jsse.WolfSSLProvider;
...
Security.insertProviderAt(new WolfSSLProvider(), 1);
```

There are also additional Android examples using wolfSSL JNI in the
[wolfssl-examples](https://github.com/wolfssl/wolfssl-examples/tree/master/android) repository.

### Android AOSP System Level Installation

wolfJSSE can be installed inside an Android AOSP build and registered at the
OS/system level. This will allow wolfJSSE to be registered as the highest
priority JSSE provider on Android, thus allowing any application using the
Java Security API to automatically use wolfJSSE and wolfSSL.

For details on how to install wolfJSSE in Android AOSP, see the README located
in the [./platform/android_aosp](./platform/android_aosp) directory.

Additional instructions can be found on the wolfSSL.com website:
[Installing a JSSE Provider in Android OSP](https://www.wolfssl.com/docs/installing-a-jsse-provider-in-android-osp/).

## Behavior and Functionality Notes

### JSSE Class Implementation Support

wolfJSSE extends or implements the following JSSE classes. Note that
SSLContext `DTLSv1.3` support is only supported through the `SSLEngine`
interface.

- javax.net.ssl.SSLContextSpi
    - SSL, TLS, DEFAULT, TLSv1, TLSv1.1, TLSv1.2, TLSv1.3, DTLSv1.3
- javax.net.ssl.KeyManagerFactorySpi
    - PKIX, X509, SunX509
- javax.net.ssl.TrustManagerFactorySpi
    - PKIX, X509, SunX509
- javax.net.ssl.SSLEngine
- javax.net.ssl.SSLSession / ExtendedSSLSession
- javax.net.ssl.X509KeyManager / X509ExtendedKeyManager
- javax.net.ssl.X509TrustManager / X509ExtendedTrustManager
- javax.net.ssl.SSLServerSocket
- javax.net.ssl.SSLServerSocketFactory
- javax.net.ssl.SSLSocket
- javax.net.ssl.SSLSocketFactory
- javax.net.ssl.SSLSessionContext
- java.security.cert.X509Certificate
- javax.security.cert.X509Certificate

### Provider Services Are Read-Only

After the wolfJSSE provider is constructed, its services cannot be changed at
runtime. `put()`, `remove()`, `putService()`, `load()` and the other
`Provider` / `Properties` methods that would add, change or remove a service
throw `SecurityException`. The collection views returned by `keySet()`,
`values()` and `entrySet()` are read-only and throw
`UnsupportedOperationException` if modified. This stops application code from
potentially registering a non-wolfSSL implementation under the wolfJSSE name,
for example with `put("SSLContext.TLSv1.3", ...)`.

### Secure Renegotiation Support

wolfSSL JNI and JSSE provider wrap native wolfSSL APIs to enable and conduct
secure renegotiation. For secure renegotiation functionality to be available
in wolfSSL JNI, and enabled for use in wolfJSSE, native wolfSSL must be
compiled with secure renegotiation support:

```
$ ./configure --enable-secure-renegotiation
```

Or by defining `-DHAVE_SECURE_RENEGOTIATION`.

### Socket I/O and Virtual Threads

On JDKs with virtual threads, wolfJSSE waits for I/O in Java so the carrier
thread can run other tasks. Otherwise, wolfSSL uses
[native polling](#native-file-descriptor-events) or stream callbacks inside JNI.

wolfJSSE chooses an I/O path for each `SSLSocket` at the first handshake,
whether you call `startHandshake()` or begin with a read or write. The socket
keeps that path even if you switch between platform and virtual threads.
With `SSLEngine`, your application manages network buffers and I/O.

If you wrap a `Socket` with `autoClose=true`, `SSLSocket.close()` also closes
the underlying socket. With `autoClose=false`, you retain it.

```text
With virtual threads (JDK 21+ or JDK 19-20 with --enable-preview)
  +-- Socket created or accepted by wolfJSSE --> Java selector
  +-- Socket supplied by your application
       +-- autoClose=true ---------------------> Java streams
       +-- autoClose=false
            +-- Plain Socket on POSIX ---------> Java selector
            +-- Plain Socket on Windows -------> Java streams
            +-- Socket subclass ---------------> Java streams

Without virtual threads (JDK 8-18 or JDK 19-20 without --enable-preview)
  +-- Socket with a usable file descriptor ----> Native poll() or select()
  +-- Wrapped socket without one --------------> JNI stream callbacks
```

If you pass **pre-read data** to `createSocket(socket, consumed, autoClose)`,
wolfJSSE reads `consumed` first. On JDKs with virtual threads, wolfJSSE uses
Java streams unless `consumed` is a plain `ByteArrayInputStream`.

#### Selector Fallback

To use a Java selector, wolfJSSE needs an accessible file descriptor, the
JDK's built-in selector provider, and the `jdk.net` module. If any is
missing, wolfJSSE uses Java streams. Retained sockets also use streams if
`F_DUPFD_CLOEXEC` cannot duplicate the descriptor.

`--limit-modules=java.se` excludes `jdk.net`. Even on a full JDK, the JVM
may leave `jdk.net` unresolved when you launch a named module. To enable
`jdk.net`, launch with `--add-modules jdk.net` or add `requires jdk.net;`
to `module-info.java`. Use `-Dwolfjsse.debug=true` to see why the selector
adapter is unavailable.

The handshake fails if the JDK throws an `IOException` while opening the
selector or registering the socket, or an `Error` while starting the selector
or watcher thread. Switching to streams would silently drop the write timeout.

#### Timeouts and Interruption

| I/O path | `SO_TIMEOUT` limits | Interrupting a waiting virtual thread |
| --- | --- | --- |
| Java selector | Each wait for read or write readiness | Closes the TLS connection |
| JDK socket streams | Reads only | Can close the underlying socket even with `autoClose=false` |

With a **Java selector**, wolfSSL uses non-blocking I/O. You can retry a
timed-out read. A write timeout closes the TLS connection. Interrupted
platform threads keep waiting.

With **Java streams**, native callbacks buffer encrypted data. The calling
thread handles socket I/O and flushes custom output streams after writing
TLS records. Custom streams control their own timeouts and cancellation.
JDK socket streams have no write timeout. An HTTP client can cancel a
handshake by closing the underlying socket.

For a retained plain socket using streams, set `SO_TIMEOUT` on the
`SSLSocket`. While waiting for data, wolfJSSE checks for `close()` after
100 ms, then doubles the interval up to one second. The read deadline still
applies. Incoming data wakes the reader immediately.

#### Closing and Reusing Sockets

Always call `SSLSocket.close()`. Repeating the call is safe. wolfJSSE tries
to send `close_notify` but cannot guarantee delivery. Before reusing a
retained socket, finish all TLS I/O and confirm the peer is ready to switch
protocols.

* With a **Java selector**, a positive `SO_LINGER` limits how long wolfJSSE
  retries the alert. If you close a retained socket directly, the peer may
  not detect the close until wolfJSSE releases the duplicate descriptor.
* With **Java streams**, wolfJSSE skips the alert if `SO_LINGER` is zero.
  With `autoClose=true`, a positive `SO_LINGER` limits the combined wait for
  the current write and the alert. If you disable linger, the limit is 100 ms.
* On a **retained stream**, `close()` gives a plain socket reader up to
  200 ms to finish and restore `SO_TIMEOUT`. The last I/O operation may send
  the alert after `close()` returns so the reader cannot consume a plaintext
  reply. A custom read can delay the alert indefinitely.

If two threads call `close()`, the second waits unless it holds the
`SSLSocket` monitor or runs a callback the first thread needs. On retained
streams, `close()` also waits for a write in progress. Virtual threads wait
up to 200 ms in each case. Platform threads have no deadline.

A write on a retained stream can block indefinitely, even with a positive
`SO_LINGER`. To cancel it, close the underlying socket from another thread.
If a TLS callback closes its own socket, wolfJSSE defers cleanup until the
native call returns.

During `close()`, clients can cache a queued **TLS 1.3 ticket** on the
selector path or a plain socket stream with `autoClose=true`. Retained
streams leave unread bytes in place. On retained or custom streams, read
application data before closing to process tickets.

#### Memory, Descriptors, and Threads

* **Selectors** start on demand, hold no TLS record buffers, and shut down
  after one second with no registered sockets. The limit is one selector
  per four processors (minimum one, maximum eight).
* **Retained sockets** on a selector each use one extra descriptor. On
  POSIX, closing the `SSLSocket` leaves `O_NONBLOCK` set on the original
  descriptor. One platform thread per selector checks for closed sockets
  every 100 ms. A shared cleanup pool releases duplicate descriptors without
  waiting for parked readers. Its thread limit matches the selector limit.
* **Java streams** share a cache of up to 32 cleared ciphertext buffers,
  each at most 17 KiB. The 544 KiB limit applies only to the cache. Active
  sockets can allocate more. Custom streams bypass the cache. The
  [direct buffer pool](#wolfssl-jnijsse-specific-security-properties) is
  separate.
* For **stream alerts** with `autoClose=true`, a shared timer stops stalled
  writes on plain sockets. Up to eight shared daemon threads send alerts
  on custom streams or on plain sockets while the timer starts. The deadline
  includes the wait for a worker or the timer. If it expires first, wolfJSSE
  skips the alert.

On JDK 9 and later, a cleaner releases the native session, selector
registration, and any duplicate descriptor when an unclosed `SSLSocket`
becomes unreachable.

### Native File Descriptor Events

`WolfSSLSession.setFd()` uses native `poll()` or `select()` on every JDK.
wolfJSSE calls it when the JDK lacks virtual threads and the socket has a
usable file descriptor.

To wait in Java, JNI applications can call `WolfSSLSession.setFdForPolling()`
instead of `setFd()` before the first TLS operation. `supportsJavaPolling()`
checks runtime support. If registration returns `false`, use `setFd()` or
I/O callbacks. The `setFdForPolling()` Javadoc explains when to call
`waitForIO()` and `stopPolling()`.

On POSIX, wolfSSL JNI defaults to `poll()` because `select()` requires
descriptor numbers below `FD_SETSIZE` (usually 1024). A process with many
open connections can exceed this limit even when it watches only one
socket. To use `select()`, build the JNI library with
`make CFLAGS=-DWOLFJNI_USE_IO_SELECT`.

On Windows, wolfSSL JNI uses `select()`. `FD_SETSIZE` limits the number of
sockets in an `fd_set`, regardless of their values.

### Security Property Support

wolfJSSE allows for some customization through the `java.security` file
and use of Security properties.

#### Pre-Existing Java Security Properties

Support is included for the following pre-existing Java Security properties.

| System Property | Default | To Enable | Description |
| --- | --- | --- | --- |
| keystore.type | JKS | String | Specifies the default KeyStore type |
| jdk.tls.disabledAlgorithms | | String | Disables algorithms, TLS protocol versions, and key lengths |

**keystore.type (String)** - Specifies the default KeyStore type. This defaults
to JKS, but could be set to something else if desired.

**jdk.tls.disabledAlgorithms (String)** - Can be used to disable algorithms,
TLS protocol versions, and key lengths, among other things. This should be a
comma-delimited String. wolfJSSE includes partial support for this property,
with supported items including disabling SSL/TLS protocol versions and setting
minimum RSA/ECC/DH key sizes. An example of potential use:

```
jdk.tls.disabledAlgorithms=SSLv3, TLSv1.1, DH keySize < 1024, EC keySize < 224, RSA keySize < 1024
```

#### wolfSSL JNI/JSSE Specific Security Properties

The following custom wolfSSL JNI/JSSE specific Security property settings are
supported. These can be placed into the `java.security` file and will be parsed
and used by wolfSSL JNI/JSSE.

| System Property | Default | To Enable | Description |
| --- | --- | --- | --- |
| wolfssl.readWriteByteBufferPool.disabled | "false" | "true" | Disables the direct buffer pool |
| wolfssl.readWriteByteBufferPool.size | 16 | Integer | Limits how many direct buffers each pool retains |
| wolfssl.readWriteByteBufferPool.bufferSize | 17408 | String | Sets the size of each direct buffer in bytes |
| wolfjsse.enabledCipherSuites | | String | Restricts enabled cipher suites |
| wolfjsse.enabledSupportedCurves | | String | Restricts enabled named groups (ECC curves and PQC/hybrid groups) |
| wolfjsse.enabledSignatureAlgorithms | | String | Restricts enabled signature algorithms |
| wolfjsse.keystore.type.required | | String | Restricts KeyStore type |
| wolfjsse.clientSessionCache.disabled | | "true" | Disables client session cache |
| wolfjsse.X509KeyManager.disableCache | "false" | "true" | Disables X509KeyManager KeyStore entry caching |
| wolfjsse.skipFIPSCAST | "false" | "true" | Skips FIPS CAST during wolfJSSE init |

**wolfssl.readWriteByteBufferPool.disabled (String)** - Set to `true` to
disable pooling. By default, `WolfSSLSession` uses pooled direct buffers to
avoid unaligned memory access at nonzero byte array offsets.

```
wolfssl.readWriteByteBufferPool.disabled=true
```

**wolfssl.readWriteByteBufferPool.size (Integer)** - Set the maximum number
of direct buffers each pool retains. Use a positive integer (default 16).
Pools grow on demand. Each platform thread has its own pool. Virtual threads
share one pool per four processors (minimum one, maximum eight).

```
wolfssl.readWriteByteBufferPool.size=16
```

**wolfssl.readWriteByteBufferPool.bufferSize (String)** - Set the size of
each direct buffer in bytes. Use a positive integer. The default of 17,408
bytes (17 KiB) holds 16 KiB of TLS data plus record overhead. Smaller
buffers may require more calls to `wolfSSL_read()` or `wolfSSL_write()`.

```
wolfssl.readWriteByteBufferPool.bufferSize=17408
```

**wolfjsse.enabledCipherSuites (String)** - Allows restriction of the enabled
cipher suites to those listed in this Security property. When set, applications
wil not be able to override or add additional suites at runtime without
changing this property. This should be a comma-delimited String. Example use:

```
wolfjsse.enabledCipherSuites=TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
```

**wolfjsse.enabledSupportedCurves (String)** - Allows setting of specific
named groups (ECC curves and post-quantum / hybrid groups such as ML-KEM)
to be enabled for SSL/TLS connections, on both the client and server side.
This propagates down to the native wolfSSL API `wolfSSL_UseSupportedCurve()`.
Unknown group names and groups not supported by the native wolfSSL build are
ignored, matching the JDK contract for named-group configuration (the JDK 20+
`SSLParameters.setNamedGroups()` javadoc and SunJSSE handling of
`jdk.tls.namedGroups`). If no usable groups remain for the session (for
example all groups are unrecognized, or all groups are PQC and TLS 1.3 is
not enabled), connection establishment fails with an SSLException, matching
SunJSSE behavior when `jdk.tls.namedGroups` contains no supported named
groups. This should be a comma-delimited String. Group names
are matched case insensitively. Both compact (`MLKEM768`, `X25519MLKEM768`)
and IETF (`ML-KEM-768`, `SecP256r1MLKEM768`) spellings are recognized for PQC
and hybrid groups when native wolfSSL was built with `--enable-mlkem`. This
property is the lowest-precedence named-groups source: it is overridden by
the `jdk.tls.namedGroups` System property, which in turn is overridden by
the `SSLParameters.setNamedGroups()` API (JDK 20+). Only a single source
is applied per session. Example use:

```
wolfjsse.enabledSupportedCurves=secp256r1, secp521r1
```

```
wolfjsse.enabledSupportedCurves=X25519MLKEM768, SecP256r1MLKEM768, ML-KEM-768
```

**wolfjsse.enabledSignatureAlgorithms (String)** - Allows restriction of the
signature algorithms sent in the TLS ClientHello Signature Algorithms
Extension. By using/setting this property, native wolfSSL will not populate
the extension with default values, which are based on what algorithms have been
compiled into the native wolfSSL library. This should be a comma-delimited
String of signature algorithm + MAC combinations. Example use:

```
wolfjsse.enabledSignatureAlgorithms=RSA+SHA256:ECDSA+SHA256
```

Entries not supported by the native wolfSSL build are ignored, matching the
JDK contract for signature scheme configuration (the JDK 19+
`SSLParameters.setSignatureSchemes()` javadoc states providers should ignore
unknown signature scheme names). If no entry in the list is supported,
connection establishment fails with an SSLException rather than silently
proceeding with default signature algorithms.

Standalone scheme tokens (no MAC component) are also accepted, including
ED25519, ED448, and the FIPS 204 ML-DSA names (`ML-DSA-44`, `ML-DSA-65`,
`ML-DSA-87`):

```
wolfjsse.enabledSignatureAlgorithms=ML-DSA-87:ECDSA+SHA384
```

Note: the ML-DSA names additionally require a native wolfSSL version whose
signature-algorithm list parser accepts ML-DSA entries. As of wolfSSL 5.9.1,
native `wolfSSL_set1_sigalgs_list()` does not accept ML-DSA names. wolfJSSE
probes each configured entry against the native parser and skips entries
native does not support (with an INFO debug log), so until native support is
available ML-DSA entries are ignored and remaining supported entries still
apply. Connections fail with an SSLException only when no configured entry
is supported.

**wolfjsse.keystore.type.required (String)** - Can be used to specify a KeyStore
type that is required to be used. If this is set, wolfJSSE will not allow use
of any KeyStore instances that are not of this type. One use of this option
is when using wolfCrypt FIPS 140-2/3 with wolfJCE registered as a JCE provider.
This option can be used to restrict use of the wolfJCE "WKS" KeyStore type
to help ensure conformance to using FIPS-validated cryptography. Other
non-wolfJCE KeyStore implementations may not use/consume FIPS validated crypto.

**wolfjsse.clientSessionCache.disabled (String)** - Can be used to disable
the Java client session cache. Disabling this will cause client-side session
resumption to no longer resume, making all connections fall back to a full
handshake. This should be set to the String "true" if you want to disable
the Java client session cache. This does not need to be set to "enable" the
cache. The Java client cache is enabled by default.

```
wolfjsse.clientSessionCache.disabled=true
```

**wolfjsse.X509KeyManager.disableCache (String)** - Can be used to disable
KeyStore entry caching in the WolfSSLKeyX509 (X509ExtendedKeyManager) implementation.
When set to "true", the X509KeyManager will revert to the original behavior of
calling KeyStore methods directly for each operation instead of using cached
entries. This can be useful for debugging, compatibility testing, or when
KeyStore contents may change dynamically. Caching is enabled by default for
performance. This should be set to the String "true" to disable caching:

```
wolfjsse.X509KeyManager.disableCache=true
```

**wolfjsse.skipFIPSCAST (String)** - Can be used to skip FIPS CAST (Conditional
Algorithm Self Test) execution that happens up front during wolfJSSE
initialization. wolfCrypt FIPS runs each algorithm CAST when an algorithm is
first used. Without this set to true, wolfJSSE runs CASTs up front at
initialization that have not been run yet. In older versions of wolfssljni,
setting this to true was needed to avoid running CASTs twice when
WolfSSLProvider (wolfJSSE) and WolfCryptProvider (wolfJCE) were used together.
wolfJCE re-runs all CASTs, including ones that have already passed, so when
using both providers register WolfCryptProvider first, or call wolfJCE's
`Fips.runAllCast_fips()` before other threads use either provider. If used,
this property must be set before `WolfSSLProvider` is constructed:

```
wolfjsse.skipFIPSCAST=true
```

If there are other Security properties you would like to use with wolfJSSE,
please contact support@wolfssl.com.

### System Property Support

wolfJSSE allows some customization through the use of System properties. Since
these are **System** properties and not **Security** properties, they will not
get picked up if placed in the `java.security` file. That file is only used
with/for Security properties (see section above).

**javax.net.ssl.keyStore (String)** - Can be used to specify the KeyStore file
to use for KeyManager objects. An alternative to passing in the KeyStore file
programatically at runtime.

**javax.net.ssl.keyStoreType (String)** - Can be used to specify the KeyStore
type to use when getting KeyStore instances inside KeyManager objects.

**javax.net.ssl.keyStorePassword (String)** - Can be used to specify the
KeyStore password to use for initializing KeyManager instances.

**javax.net.ssl.trustStore (String)** - Can be used to specify the KeyStore
file to use with TrustManager objects. An alternative to passing in the
KeyStore file programatically at runtime.

**javax.net.ssl.trustStoreType (String)** - Can be used to specify the KeyStore
type to use when loading KeyStore inside TrustManager objects.

**javax.net.ssl.trustStorePassword (String)** - Can be used to specify the
KeyStore password to use when loading KeyStore inside TrustManager objects.

**jdk.tls.client.enableSessionTicketExtension (boolean)** - Session tickets
are enabled in different ways depending on the JDK implementation. For
Oracle/OpenJDK and variants, this System property enables session tickets and
was added in Java 13. Should be set to "true" to enable.

**jdk.tls.server.SignatureSchemes (String)** - Controls which signature
algorithms are advertised and used by the server if set. Scheme names not
recognized by wolfJSSE or not supported by the native wolfSSL build are ignored
(matching SunJSSE). If no configured scheme is supported, connection
establishment fails with an SSLException.

**jdk.tls.client.SignatureSchemes (String)** - Controls which signature
algorithms are advertised and used by the client if set. Scheme names not
recognized by wolfJSSE or not supported by the native wolfSSL build are ignored
(matching SunJSSE). If no configured scheme is supported, connection
establishment fails with an SSLException.

**jdk.tls.namedGroups (String)** - Comma-delimited list of TLS named groups
to advertise and accept, applied on both the client and server side
(matching SunJSSE behavior on JDK 20+). Group names are matched case
insensitively and recognize both classical curves (`secp256r1`,
`secp384r1`) and PQC / hybrid groups (`X25519MLKEM768`, `SecP256r1MLKEM768`,
`ML-KEM-768`) when native wolfSSL was built with `--enable-mlkem`. Precedence
when multiple sources are set: `SSLParameters.setNamedGroups()` (JDK 20,
JDK-8281236) overrides this property, and this property overrides the
`wolfjsse.enabledSupportedCurves` Security property. Only a single source is
applied per session. Unknown group names and groups not supported by the
native wolfSSL build are ignored (matching SunJSSE). If the list yields no
usable groups at all, connection establishment fails with an SSLException,
matching SunJSSE behavior when `jdk.tls.namedGroups` contains no supported
named groups.

```
java -Djdk.tls.namedGroups=X25519MLKEM768,secp256r1 ...
```

**jdk.tls.useExtendedMasterSecret (boolean)** - Can be used to enable or
disable the use of the Extended Master Secret (EMS) extension. This extension
is enabled by default, unless explicitly disabled by setting this property to
false.

**jdk.tls.allowLegacyMasterSecret (boolean)** - Set to "false" to require the
Extended Master Secret (EMS) extension. A TLS 1.2 (or earlier) handshake that
does not negotiate EMS then fails instead of falling back to a legacy master
secret. TLS 1.3 is not affected. Default is "true". Only "true" and "false" are
accepted values - on other values handshakes will fail with an `SSLException`.
A "false" value is ignored when `jdk.tls.useExtendedMasterSecret` is "false".
Needs native wolfSSL 5.9.4 or later. With older versions, or when EMS is not
compiled in, setting it to "false" makes handshakes fail with an `SSLException`
when a protocol below TLS 1.3 can be negotiated, since EMS cannot be required.

**wolfjsse.autoSNI (boolean)** - Controls automatic Server Name Indication (SNI)
extension setting based on hostname or peer address. When set to "true", enables
legacy behavior where SNI is automatically configured from hostname/peer
information even without explicit SSLParameters configuration. Default value is
"false", where SNI is only set when explicitly configured through SSLParameters.

**wolfssl.skipLibraryLoad (boolean)** - When set to "true",
`wolfSSL.loadLibrary()` will skip the default `System.loadLibrary()` calls for
native wolfSSL and wolfSSL JNI libraries. This is useful when applications need
to load the native libraries themselves using custom logic, for example when
bundling the native library inside a JAR file and extracting it at runtime. The
property must be set before `wolfSSL.loadLibrary()` is called, either directly
or via `WolfSSLProvider()` constructor. Applications can check if library
loading was skipped by calling `wolfSSL.isLibraryLoadSkipped()`.

Setting via command line:

```
java -Dwolfssl.skipLibraryLoad=true ...
```

Setting programmatically before library load:

```java
System.setProperty("wolfssl.skipLibraryLoad", "true");

/* Load native libraries with custom logic here */
System.load("/path/to/libwolfssl.so");
System.load("/path/to/libwolfssljni.so");

/* Then use wolfSSL as normal */
wolfSSL.loadLibrary();
```

If there are other System properties you would like to use with wolfJSSE,
please contact support@wolfssl.com.

## Release Notes

Release notes can be found in [ChangeLog.md](./ChangeLog.md).

## Support

For support inquiries and feedback please contact support@wolfssl.com.

