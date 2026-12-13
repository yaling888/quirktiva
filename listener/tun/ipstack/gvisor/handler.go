//go:build !nogvisor

package gvisor

import (
	"encoding/binary"
	"net"
	"net/netip"
	"time"

	"github.com/phuslu/log"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/yaling888/quirktiva/adapter/inbound"
	"github.com/yaling888/quirktiva/common/pool"
	C "github.com/yaling888/quirktiva/constant"
	D "github.com/yaling888/quirktiva/listener/tun/ipstack/commons"
	"github.com/yaling888/quirktiva/listener/tun/ipstack/gvisor/adapter"
)

var _ adapter.Handler = (*gvHandler)(nil)

type gvHandler struct {
	gateway   netip.Addr
	gateway6  netip.Addr
	dnsHijack []C.DNSUrl

	tcpIn chan<- C.ConnContext
	udpIn chan<- *inbound.PacketAdapter

	tp C.Type
}

func (gh *gvHandler) HandleTCP(tunConn net.Conn) {
	var (
		lAddrPort netip.AddrPort
		rAddrPort netip.AddrPort
	)
	if ap, ok := tunConn.RemoteAddr().(*net.TCPAddr); ok {
		lAddrPort = ap.AddrPort()
	}
	if ap, ok := tunConn.LocalAddr().(*net.TCPAddr); ok {
		rAddrPort = ap.AddrPort()
	}

	if !lAddrPort.IsValid() || !rAddrPort.IsValid() {
		log.Debug().Msg("[GVisor] tcp endpoint not connected")
		_ = tunConn.Close()
		return
	}

	if D.ShouldHijackDns(gh.dnsHijack, rAddrPort, "tcp") {
		go func(dnsConn net.Conn, addr netip.AddrPort) {
			log.Debug().NetIPAddrPort("addr", addr).Msg("[TUN] hijack tcp dns")

			defer func(c net.Conn) {
				_ = c.Close()
			}(dnsConn)

			err1 := dnsConn.SetReadDeadline(time.Now().Add(C.DefaultTCPTimeout))
			if err1 != nil {
				return
			}

			buf := pool.NewBuffer()
			defer buf.Release()

			length, err1 := buf.ReadUint16be(dnsConn)
			if err1 != nil {
				return
			}

			_, err1 = buf.ReadFullFrom(dnsConn, int64(length))
			if err1 != nil {
				return
			}

			msg, err1 := D.RelayDnsPacket(buf.Bytes())
			if err1 != nil {
				return
			}

			buf.Reset()

			length = uint16(len(msg))
			_ = binary.Write(buf, binary.BigEndian, length)

			_, err1 = buf.Write(msg)
			if err1 != nil {
				return
			}

			_, _ = buf.WriteTo(dnsConn)
		}(tunConn, rAddrPort)

		return
	}

	gh.tcpIn <- inbound.NewSocketBy(tunConn, lAddrPort, rAddrPort, gh.tp)
}

func (gh *gvHandler) HandleUDP(stack *stack.Stack, id stack.TransportEndpointID, pkt *stack.PacketBuffer) {
	defer pkt.DecRef()

	rAddrPort := id.Local
	if !rAddrPort.IsValid() {
		log.Debug().Msg("[GVisor] udp endpoint not connected")
		return
	}
	if rAddrPort.Addr().Is4In6() {
		rAddrPort = netip.AddrPortFrom(rAddrPort.Addr().Unmap(), rAddrPort.Port())
	}

	if rAddrPort.Addr() == gh.gateway || rAddrPort.Addr() == gh.gateway6 {
		return
	}

	lAddrPort := id.Remote
	if !lAddrPort.IsValid() {
		log.Debug().Msg("[GVisor] udp endpoint not connected")
		return
	}
	if lAddrPort.Addr().Is4In6() {
		lAddrPort = netip.AddrPortFrom(lAddrPort.Addr().Unmap(), lAddrPort.Port())
	}

	data := pkt.ToView()
	headerSize := pkt.HeaderSize()
	if data.Size() <= headerSize {
		return
	}

	data.TrimFront(headerSize)

	nicID := pkt.NICID

	if D.ShouldHijackDns(gh.dnsHijack, rAddrPort, "udp") {
		go func() {
			log.Debug().NetIPAddrPort("addr", rAddrPort).Msg("[TUN] hijack udp dns")

			defer data.Release()

			msg, err := D.RelayDnsPacket(data.AsSlice())
			if err != nil {
				return
			}

			conn, err := dialUDP(stack, nicID, rAddrPort, lAddrPort)
			if err != nil {
				return
			}

			_, _ = conn.Write(msg)
			_ = conn.Close()
		}()
		return
	}

	udpPkt := &packet{
		stack: stack,
		nicID: nicID,
		lAddr: lAddrPort,
		data:  data,
	}

	select {
	case gh.udpIn <- inbound.NewPacketBy(udpPkt, lAddrPort, rAddrPort, gh.tp):
	default:
		log.Debug().
			NetIPAddrPort("lAddrPort", lAddrPort).
			NetIPAddrPort("rAddrPort", rAddrPort).
			Msg("[GVisor] drop udp packet, because inbound queue is full")
		udpPkt.Drop()
	}
}
