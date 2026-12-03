# jwskeychain

> [!IMPORTANT]
> **This repository has moved and is archived.** Development continues at
> [https://github.com/rdkcentral/jwskeychain](https://github.com/rdkcentral/jwskeychain).
> Please open issues and pull requests there.

A Go library for handling certificate-based trust chain secured JWS and JWTs.

[![Apache V2 License](http://img.shields.io/badge/license-Apache%20V2-blue.svg)](https://github.com/xmidt-org/jwskeychain/blob/main/LICENSE)
[![GitHub Release](https://img.shields.io/github/release/xmidt-org/jwskeychain.svg)](https://github.com/xmidt-org/jwskeychain/releases)
[![GoDoc](https://pkg.go.dev/badge/github.com/xmidt-org/jwskeychain)](https://pkg.go.dev/github.com/xmidt-org/jwskeychain)

## Features

- Extracts and validates the certificate chains from JWS/JWTs against trusted roots.
- Customizable trust policies and options
- `v1` of this library works with lestrrat-go `v2`
- `v2` of this library works with lestrrat-go `v3`

## Installation

To install the library, use `go get`:

```sh
go get github.com/xmidt-org/jwskeychain
```
