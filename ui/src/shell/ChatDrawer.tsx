import { ChatPanel } from "@/chat";
import { Drawer, DrawerContent, DrawerDescription, DrawerHeader, DrawerTitle } from "@/components/vendor/smooth-drawer/drawer";

export interface ChatDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Called after each reply, so the shell reloads what the chat may have changed. */
  onReply: () => void;
}

/**
 * Goblin: the guide's chat panel in Kokonut's smooth drawer. The session outlives the drawer's content.
 * modal={false} drops vaul's overlay, whose scroll lock injects a <style> element the CSP refuses;
 * autoFocus moves focus into the drawer before the rest of the page is hidden from assistive technology.
 */
export function ChatDrawer({ open, onOpenChange, onReply }: ChatDrawerProps) {
  return (
    <Drawer open={open} onOpenChange={onOpenChange} direction="right" modal={false} autoFocus>
      <DrawerContent className="w-[400px] max-w-[92vw] border-border bg-page dark:bg-page data-[vaul-drawer-direction=right]:sm:max-w-[400px]">
        <DrawerHeader className="border-b border-border px-4 py-3">
          <DrawerTitle className="text-[14px]">Goblin</DrawerTitle>
          <DrawerDescription className="text-[12px] text-muted-foreground">
            The engagement guide. It plans and explains; runs still need your approval.
          </DrawerDescription>
        </DrawerHeader>
        <ChatPanel onReply={onReply} />
      </DrawerContent>
    </Drawer>
  );
}
