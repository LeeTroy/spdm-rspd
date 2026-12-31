project('spdm-rspd', 'c',
  version: '0.1.0',
  license: 'Apache-2.0',
  meson_version: '>=1.1.0',
  default_options: [
    'prefix=/usr',
    'c_std=gnu11',
    'warning_level=2',
    'optimization=2',
    'debug=false',
    'b_lto=true',
  ])

cc = meson.get_compiler('c')
fs = import('fs')

if not fs.exists('libspdm/CMakeLists.txt')
  error('libspdm submodule missing, see README.md')
endif

libspdm_archs = {
  'aarch64': ['aarch64', 'AARCH64_GCC'],
  'x86_64': ['x64', 'GCC'],
}
cpu = host_machine.cpu_family()
if cpu not in libspdm_archs
  error('Unsupported processor ' + cpu)
endif

# ---------------------------------------------------------------------------
# libspdm 4.0.0 with its bundled OpenSSL 3.5, built by its own CMake files
#
# Only the capabilities the responder offers are built in: each of the others
# would need its own HAL hooks in src/spdm_hal.c. The same definitions must
# apply to libspdm and to this program, as they change structure sizes.
# ---------------------------------------------------------------------------
libspdm_defs = [
  '-DLIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES=0',
  '-DLIBSPDM_ENABLE_CAPABILITY_PSK_CAP=0',
  '-DLIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP=0',
  '-DLIBSPDM_ENABLE_CAPABILITY_CSR_CAP=0',
  '-DLIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP=0',
  '-DLIBSPDM_ENABLE_CAPABILITY_MEL_CAP=0',
  '-DLIBSPDM_ENABLE_CAPABILITY_EVENT_CAP=0',
  '-DLIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP=0',
  '-DLIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP=0',
  '-DLIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP=0',
  '-DLIBSPDM_EVENT_RECIPIENT_SUPPORT=0',
  '-DLIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT=0',
]

libspdm_libs = [
  'spdm_responder_lib',
  'spdm_common_lib',
  'spdm_secured_message_lib',
  'spdm_transport_mctp_lib',
  'spdm_transport_tcp_lib',
  'spdm_crypt_lib',
  'spdm_crypt_ext_lib',
  'cryptlib_openssl',
  'rnglib',
  'memlib',
  'malloclib',
  'debuglib',
  'platform_lib',
]

# The compiler command may start with ccache and carry arguments, such as
# --sysroot. libspdm passes only the compiler itself on to its OpenSSL build.
libspdm_cc = ''
libspdm_cflags = []
foreach arg : cc.cmd_array()
  if libspdm_cc != ''
    libspdm_cflags += arg
  elif fs.name(arg) not in ['ccache', 'sccache']
    libspdm_cc = arg
  endif
endforeach
libspdm_cflags += libspdm_defs
libspdm_cmake_args = [
  '-DARCH=' + libspdm_archs[cpu][0],
  '-DTOOLCHAIN=' + libspdm_archs[cpu][1],
  '-DTARGET=Release',
  '-DCRYPTO=openssl',
  '-DDISABLE_TESTS=1',
  '-DCMAKE_C_COMPILER=' + libspdm_cc,
  '-DCMAKE_C_FLAGS=' + ' '.join(libspdm_cflags),
]
if meson.is_cross_build()
  libspdm_cmake_args += [
    '-DCMAKE_SYSTEM_NAME=Linux',
    '-DCMAKE_SYSTEM_PROCESSOR=' + cpu,
    '-DCMAKE_AR=' + find_program('ar').full_path(),
    '-DCMAKE_RANLIB=' + find_program('ranlib').full_path(),
    '-DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER',
    '-DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY',
    '-DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY',
  ]
endif

libspdm_outputs = ['libspdm.stamp']
foreach lib : libspdm_libs + ['crypto']
  libspdm_outputs += 'lib' + lib + '.a'
endforeach

libspdm_build = meson.current_build_dir() / 'libspdm-build'
libspdm = custom_target('libspdm',
  output: libspdm_outputs,
  command: [
    find_program('scripts/build-libspdm.sh'),
    meson.current_source_dir() / 'libspdm',
    libspdm_build,
    '@OUTDIR@',
    get_option('libspdm_jobs').to_string(),
    ','.join(libspdm_libs),
    libspdm_cmake_args,
  ],
  depend_files: files('libspdm/CMakeLists.txt'),
  console: true)

libspdm_archives = []
foreach i : range(1, libspdm_outputs.length())
  libspdm_archives += libspdm[i]
endforeach

libspdm_dep = declare_dependency(
  # Not a source: makes the compiler wait for the OpenSSL headers
  sources: libspdm[0],
  link_with: libspdm_archives,
  include_directories: include_directories(
    'libspdm/include',
    'libspdm/include/hal',
    'libspdm/os_stub/include',
    is_system: true),
  compile_args: libspdm_defs + [
    # What libspdm itself sets for CRYPTO=openssl and TARGET=Release
    '-DLIBSPDM_SM2_KEY_EXCHANGE_P256_SUPPORT=0',
    '-DLIBSPDM_AEAD_SM4_128_GCM_SUPPORT=0',
    '-DLIBSPDM_DEBUG_ENABLE=0',
    # Created during the build, so include_directories() cannot name it
    '-isystem', libspdm_build / 'os_stub/openssllib/openssl-install/include',
  ])

# ---------------------------------------------------------------------------
# spdm-rspd
# ---------------------------------------------------------------------------
link_args = ['-Wl,--gc-sections']
if get_option('static')
  link_args += '-static'
endif

executable('spdm-rspd',
  'src/main.c',
  'src/log.c',
  'src/peer.c',
  'src/mctp.c',
  'src/tcp.c',
  'src/bridge.c',
  'src/standalone.c',
  'src/spdm_hal.c',
  'src/cptra_ipc.c',
  'src/cptra.c',
  'src/cert_chain.c',
  'src/certs/cptra_ca_certs.c',
  'src/certs/cptra_pq_root_ca.c',
  include_directories: include_directories('src'),
  c_args: [
    '-D_GNU_SOURCE',
    '-DSPDM_RSPD_VERSION="@0@"'.format(meson.project_version()),
    '-Wno-unused-parameter',
  ],
  link_args: link_args,
  dependencies: libspdm_dep,
  install: true,
  install_dir: get_option('sbindir'))

install_data('systemd/spdm-rspd.service',
  install_dir: get_option('prefix') / 'lib/systemd/system')
