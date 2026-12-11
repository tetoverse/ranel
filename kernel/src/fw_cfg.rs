use core::hint::spin_loop;
use core::ptr::{read_volatile, write_volatile};
use x86_64::instructions::port::Port;
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTableFlags, Size4KiB,
};
use x86_64::VirtAddr;

pub const FW_CFG_PAYLOAD_VADDR: u64 = 0x4444_5000_0000;

const PORT_SEL: u16 = 0x510;
const PORT_DATA: u16 = 0x511;
const PORT_DMA_HIGH: u16 = 0x514;
const PORT_DMA_LOW: u16 = 0x518;

const FW_CFG_SIGNATURE: u16 = 0x0000;
const FW_CFG_ID: u16 = 0x0001;
const FW_CFG_FILE_DIR: u16 = 0x0019;

const DMA_ERROR: u32 = 1 << 0;
const DMA_READ: u32 = 1 << 1;
const DMA_SELECT: u32 = 1 << 3;

#[repr(C)]
struct FwCfgDmaAccess {
    control: u32,
    length: u32,
    address: u64,
}

#[inline]
unsafe fn select(selector: u16) {
    let mut port = Port::<u16>::new(PORT_SEL);
    unsafe { port.write(selector) };
}

unsafe fn read_bytes_pio(buf: &mut [u8]) {
    let mut port = Port::<u8>::new(PORT_DATA);
    for b in buf.iter_mut() {
        *b = unsafe { port.read() };
    }
}

pub fn is_present() -> bool {
    let mut sig = [0u8; 4];
    unsafe {
        select(FW_CFG_SIGNATURE);
        read_bytes_pio(&mut sig);
    }
    &sig == b"QEMU"
}

pub fn has_dma() -> bool {
    if !is_present() {
        return false;
    }
    let mut id_bytes = [0u8; 4];
    unsafe {
        select(FW_CFG_ID);
        read_bytes_pio(&mut id_bytes);
    }
    let id = u32::from_le_bytes(id_bytes);
    (id & (1 << 1)) != 0
}

pub fn find_file(name: &str) -> Option<(u16, u32)> {
    if !is_present() {
        return None;
    }
    unsafe {
        select(FW_CFG_FILE_DIR);
        let mut count_bytes = [0u8; 4];
        read_bytes_pio(&mut count_bytes);
        let count = u32::from_be_bytes(count_bytes);
        for _ in 0..count {
            let mut entry = [0u8; 64];
            read_bytes_pio(&mut entry);
            let size = u32::from_be_bytes([entry[0], entry[1], entry[2], entry[3]]);
            let selector = u16::from_be_bytes([entry[4], entry[5]]);
            let raw_name = &entry[8..64];
            let nul_pos = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
            if let Ok(entry_name) = core::str::from_utf8(&raw_name[..nul_pos]) {
                if entry_name == name {
                    return Some((selector, size));
                }
            }
        }
    }
    None
}

pub fn has_file(name: &str) -> bool {
    find_file(name).is_some()
}

pub fn load_file_mapped(
    name: &str,
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
) -> Option<&'static [u8]> {
    let (selector, size) = find_file(name)?;
    if size == 0 {
        return None;
    }

    let use_dma = has_dma();
    let desc_frame = frame_allocator
        .allocate_frame()
        .expect("fw_cfg: out of frames for DMA descriptor");
    let desc_phys = desc_frame.start_address().as_u64();
    let desc_virt = (phys_mem_offset + desc_phys).as_mut_ptr::<FwCfgDmaAccess>();

    if !use_dma {
        unsafe { select(selector) };
    }

    let total = size as usize;
    let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
    let mut offset = 0usize;

    while offset < total {
        let page_vaddr = VirtAddr::new(FW_CFG_PAYLOAD_VADDR + offset as u64);
        let page = Page::<Size4KiB>::containing_address(page_vaddr);
        let frame = frame_allocator
            .allocate_frame()
            .expect("fw_cfg: out of frames for payload");
        unsafe {
            mapper
                .map_to(page, frame, flags, frame_allocator)
                .expect("fw_cfg: failed to map payload page")
                .flush();
        }

        let chunk_len = (total - offset).min(4096);
        let frame_phys = frame.start_address().as_u64();
        let frame_virt = (phys_mem_offset + frame_phys).as_mut_ptr::<u8>();

        if use_dma {
            let ctrl = if offset == 0 {
                ((selector as u32) << 16) | DMA_SELECT | DMA_READ
            } else {
                DMA_READ
            };
            unsafe {
                write_volatile(
                    desc_virt,
                    FwCfgDmaAccess {
                        control: ctrl.to_be(),
                        length: (chunk_len as u32).to_be(),
                        address: frame_phys.to_be(),
                    },
                );
                let mut dma_high = Port::<u32>::new(PORT_DMA_HIGH);
                let mut dma_low = Port::<u32>::new(PORT_DMA_LOW);
                dma_high.write(((desc_phys >> 32) as u32).to_be());
                dma_low.write((desc_phys as u32).to_be());

                loop {
                    let status = u32::from_be(read_volatile(&(*desc_virt).control));
                    if status == 0 {
                        break;
                    }
                    if (status & DMA_ERROR) != 0 {
                        panic!("fw_cfg: DMA transfer error");
                    }
                    spin_loop();
                }
            }
        } else {
            let dst = unsafe { core::slice::from_raw_parts_mut(frame_virt, chunk_len) };
            unsafe { read_bytes_pio(dst) };
        }

        offset += chunk_len;
    }

    Some(unsafe { core::slice::from_raw_parts(FW_CFG_PAYLOAD_VADDR as *const u8, total) })
}
