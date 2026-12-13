//go:build !nogvisor

package outbound

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "unsafe"

	"github.com/phuslu/log"
	"github.com/samber/lo"
	bind "golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/yaling888/quirktiva/common/context2"
	"github.com/yaling888/quirktiva/component/dialer"
	"github.com/yaling888/quirktiva/component/iface"
	"github.com/yaling888/quirktiva/component/resolver"
	C "github.com/yaling888/quirktiva/constant"
	"github.com/yaling888/quirktiva/transport/wireguard"
)

//go:linkname controlFns golang.zx2c4.com/wireguard/conn.controlFns
var controlFns []func(network, address string, c syscall.RawConn) error

const dialTimeout = 10 * time.Second

var _ C.ProxyAdapter = (*WireGuard)(nil)

type WireGuard struct {
	*Base
	wgDevice  *device.Device
	tunDevice tun.Device
	netStack  *wireguard.Net
	bind      bind.Bind

	localIP    netip.Prefix
	localIPv6  netip.Prefix
	dnsServers []netip.Addr
	reserved   []byte
	uapiConf   []string
	threadId   string
	mtu        int
	hasV6      bool

	upOnce   sync.Once
	downOnce sync.Once
	upErr    error

	remoteDnsResolve bool
}

// DialContext implements C.ProxyAdapter
func (w *WireGuard) DialContext(ctx context.Context, metadata *C.Metadata, _ ...dialer.Option) (C.Conn, error) {
	w.up()
	if w.upErr != nil {
		return nil, fmt.Errorf("apply wireguard proxy %s config error: %w", w.threadId, w.upErr)
	}

	var cancel context.CancelFunc
	ctx, cancel = context2.WithTimeout(ctx, dialTimeout)
	defer cancel()

	if err := w.resolveDNS(metadata, false); err != nil {
		return nil, fmt.Errorf("resolve DNS failed: %w", err)
	}

	c, err := w.netStack.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(metadata.DstIP, uint16(metadata.DstPort)))
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("conn is nil")
	}
	return NewConn(&wgConn{c}, w), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (w *WireGuard) ListenPacketContext(_ context.Context, metadata *C.Metadata, _ ...dialer.Option) (C.PacketConn, error) {
	w.up()
	if w.upErr != nil {
		return nil, fmt.Errorf("apply wireguard proxy %s config failure, cause: %w", w.threadId, w.upErr)
	}

	if err := w.resolveDNS(metadata, true); err != nil {
		return nil, fmt.Errorf("resolve DNS failed: %w", err)
	}

	var lAddr netip.Addr
	if metadata.DstIP.Is6() {
		lAddr = w.localIPv6.Addr()
	} else {
		lAddr = w.localIP.Addr()
	}

	pc, err := w.netStack.ListenUDPAddrPort(netip.AddrPortFrom(lAddr, 0))
	if err != nil {
		return nil, err
	}
	if pc == nil {
		return nil, errors.New("packetConn is nil")
	}
	return NewPacketConn(&wgPConn{pc}, w), nil
}

// Cleanup implements C.Cleanup
func (w *WireGuard) Cleanup() {
	w.downOnce.Do(func() {
		if w.wgDevice != nil {
			w.wgDevice.Close()
		}
	})
}

// DisableDnsResolve implements C.DisableDnsResolve
func (w *WireGuard) DisableDnsResolve() bool {
	return true // let WireGuard resolve it
}

func (w *WireGuard) UpdateBind() {
	if w.bind == nil || w.wgDevice == nil {
		return
	}
	if s, ok := w.bind.(*wireguard.StdNetBind); ok {
		s.UpdateControlFns(getBindControlFns(w.name))
	}

	_ = w.wgDevice.BindUpdate()
	_ = w.bindSocketToInterface()
}

// bindSocketToInterface used by WinRingBind
func (w *WireGuard) bindSocketToInterface() error {
	if b, ok := w.bind.(bind.BindSocketToInterface); ok {
		interfaceName := getInterfaceName(w.iface)
		if interfaceName == "" {
			return nil
		}
		obj, err := iface.ResolveInterface(interfaceName)
		if err != nil {
			return err
		}
		_ = b.BindSocketToInterface4(uint32(obj.Index), false)
		_ = b.BindSocketToInterface6(uint32(obj.Index), false)
	}
	return nil
}

func (w *WireGuard) resolveDNS(metadata *C.Metadata, udp bool) error {
	if metadata.Host == "" {
		return nil
	}
	if w.remoteDnsResolve {
		var (
			rAddrs []netip.Addr
			err    error
		)
		if w.hasV6 {
			rAddrs, err = resolver.LookupIPByProxy(context.Background(), metadata.Host, w.name)
		} else {
			rAddrs, err = resolver.LookupIPv4ByProxy(context.Background(), metadata.Host, w.name)
		}
		if err != nil {
			return err
		}
		if udp {
			metadata.DstIP = rAddrs[0]
		} else {
			if w.hasV6 {
				v6 := lo.Filter(rAddrs, func(addr netip.Addr, _ int) bool {
					return addr.Is6()
				})
				if len(v6) > 0 {
					rAddrs = v6
				}
			}
			metadata.DstIP = rAddrs[rand.IntN(len(rAddrs))]
		}
	} else if !metadata.Resolved() {
		var (
			rAddrs []netip.Addr
			err    error
		)
		if w.hasV6 {
			rAddrs, err = resolver.LookupIP(context.Background(), metadata.Host)
		} else {
			rAddrs, err = resolver.LookupIPv4(context.Background(), metadata.Host)
		}
		if err != nil {
			return err
		}
		if udp {
			metadata.DstIP = rAddrs[0]
		} else {
			metadata.DstIP = rAddrs[rand.IntN(len(rAddrs))]
		}
	}
	return nil
}

func (w *WireGuard) up() {
	w.upOnce.Do(func() {
		w.upErr = w.init()
	})
}

func (w *WireGuard) init() error {
	host, port, _ := net.SplitHostPort(w.Addr())
	tryTimes := 0

lookup:
	endpointIP, err := resolver.ResolveProxyServerHost(host)
	if err != nil {
		if tryTimes < 5 {
			tryTimes++
			time.Sleep(2 * time.Second)
			goto lookup
		}
		return fmt.Errorf("parse server endpoint [%s] failure, cause: %w", w.Addr(), err)
	}

	p, _ := strconv.ParseUint(port, 10, 16)
	endpoint := netip.AddrPortFrom(endpointIP, uint16(p))
	w.uapiConf = append(w.uapiConf, fmt.Sprintf("endpoint=%s", endpoint))

	localIPs := make([]netip.Prefix, 0, 2)
	if w.localIP.IsValid() {
		localIPs = append(localIPs, w.localIP)
	}
	if w.localIPv6.IsValid() {
		w.hasV6 = true
		localIPs = append(localIPs, w.localIPv6)
	}

	tunDevice, netStack, err := wireguard.CreateNetTUN(localIPs, w.dnsServers, w.mtu)
	if err != nil {
		return err
	}

	wgBind := wireguard.NewDefaultBind(getBindControlFns(w.iface), w.iface, w.reserved)
	w.bind = wgBind

	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			log.Debug().Msgf("[WireGuard] [%s] "+strings.ToLower(format), append([]any{w.threadId}, args...)...)
		},
		Errorf: func(format string, args ...any) {
			log.Error().Msgf("[WireGuard] [%s] "+strings.ToLower(format), append([]any{w.threadId}, args...)...)
		},
	}

	wgDevice := device.NewDevice(tunDevice, wgBind, logger)

	log.Debug().Strs("config", w.uapiConf).Msgf("[WireGuard] initial wireguard proxy %s", w.threadId)

	err = wgDevice.IpcSet(strings.Join(w.uapiConf, "\n"))
	if err != nil {
		return err
	}

	_ = w.bindSocketToInterface()

	w.tunDevice = tunDevice
	w.netStack = netStack
	w.wgDevice = wgDevice
	w.uapiConf = nil
	w.dnsServers = nil
	w.reserved = nil
	return nil
}

func NewWireGuard(option WireGuardOption) (*WireGuard, error) {
	uapiConf := make([]string, 0, 6)
	privateKeyBytes, err := base64.StdEncoding.DecodeString(option.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("decode wireguard private key failure, cause: %w", err)
	}
	uapiConf = append(uapiConf, fmt.Sprintf("private_key=%s", hex.EncodeToString(privateKeyBytes)))

	publicKeyBytes, err := base64.StdEncoding.DecodeString(option.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("decode wireguard peer public key failure, cause: %w", err)
	}
	uapiConf = append(uapiConf, fmt.Sprintf("public_key=%s", hex.EncodeToString(publicKeyBytes)))

	if option.PresharedKey != "" {
		bytes, err := base64.StdEncoding.DecodeString(option.PresharedKey)
		if err != nil {
			return nil, fmt.Errorf("decode wireguard preshared key failure, cause: %w", err)
		}
		uapiConf = append(uapiConf, fmt.Sprintf("preshared_key=%s", hex.EncodeToString(bytes)))
	}

	var reservedBytes []byte
	if option.Reserved != "" {
		reserved := strings.TrimPrefix(strings.ToLower(option.Reserved), "0x")
		if reservedBytes, err = hex.DecodeString(reserved); err != nil || len(reservedBytes) != 3 {
			return nil, fmt.Errorf("decode wireguard reserved 3 bytes failure %w", err)
		}
	}

	var (
		localIP   netip.Prefix
		localIPv6 netip.Prefix
	)
	if option.IP != "" {
		if strings.LastIndex(option.IP, "/") < 0 {
			ip, err := netip.ParseAddr(option.IP)
			if err != nil {
				return nil, fmt.Errorf("parse wireguard ip address failure, cause: %w", err)
			}
			localIP = netip.PrefixFrom(ip, ip.BitLen())
		} else if localIP, err = netip.ParsePrefix(option.IP); err != nil {
			return nil, fmt.Errorf("parse wireguard ip address failure, cause: %w", err)
		}
	}

	if option.IPv6 != "" {
		if strings.LastIndex(option.IPv6, "/") < 0 {
			ip, err := netip.ParseAddr(option.IPv6)
			if err != nil {
				return nil, fmt.Errorf("parse wireguard ipv6 address failure, cause: %w", err)
			}
			localIPv6 = netip.PrefixFrom(ip, ip.BitLen())
		} else if localIPv6, err = netip.ParsePrefix(option.IPv6); err != nil {
			return nil, fmt.Errorf("parse wireguard ipv6 address failure, cause: %w", err)
		}
	}

	if !localIP.IsValid() && !localIPv6.IsValid() {
		return nil, errors.New("wireguard missing local ip")
	}

	dns := option.DNS
	if len(dns) == 0 {
		dns = append(dns, "1.1.1.1", "8.8.8.8")
	}
	dnsServers := make([]netip.Addr, len(dns))
	for _, d := range dns {
		if ip, err1 := netip.ParseAddr(d); err1 != nil {
			return nil, fmt.Errorf("parse wireguard dns address failure, cause: %w", err1)
		} else {
			dnsServers = append(dnsServers, ip)
		}
	}

	if localIP.IsValid() {
		uapiConf = append(uapiConf, "allowed_ip=0.0.0.0/0")
	}
	if localIPv6.IsValid() {
		uapiConf = append(uapiConf, "allowed_ip=::/0")
	}

	mtu := option.MTU
	if mtu == 0 {
		mtu = 1408
	}

	threadId := fmt.Sprintf("%s-%d", option.Name, rand.IntN(100))

	base := &Base{
		name:  option.Name,
		addr:  net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
		tp:    C.WireGuard,
		udp:   option.UDP,
		iface: option.Interface,
		rmark: option.RoutingMark,
	}
	wireGuard := &WireGuard{
		Base:       base,
		localIP:    localIP,
		localIPv6:  localIPv6,
		dnsServers: dnsServers,
		reserved:   reservedBytes,
		uapiConf:   uapiConf,
		threadId:   threadId,
		mtu:        mtu,

		remoteDnsResolve: option.RemoteDnsResolve,
	}
	return wireGuard, nil
}

// getBindControlFns used by StdNetBind
func getBindControlFns(interfaceName string) []func(network, address string, c syscall.RawConn) error {
	var bindFns []func(network, address string, c syscall.RawConn) error

	bindFns = append(bindFns, controlFns...)
	bindFns = append(bindFns, dialer.WithBindToInterfaceControlFn(getInterfaceName(interfaceName)))

	return bindFns
}

func getInterfaceName(interfaceName string) string {
	if interfaceName == "" {
		interfaceName = dialer.DefaultInterface.Load()
	}
	return interfaceName
}

type wgConn struct {
	net.Conn
}

type wgPConn struct {
	net.PacketConn
}
