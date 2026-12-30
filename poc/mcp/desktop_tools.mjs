import {desktopTools} from "./browser_tools.mjs";

export function createDesktopTools({targets,manager,login}) {
  return member => ({
    tools:desktopTools,
    async call(name,args) {
      if (name === "desktop_list") {
        if (Object.keys(args).length) return {status:"INVALID_INPUT"};
        return {status:"OK",desktops:targets.forMember(member).map(target => ({
          ...target,...manager.state(member,target),control:"none"
        }))};
      }
      if (typeof args.target !== "string" || !args.target.length || args.target.length > 64 ||
          Object.keys(args).length !== 1) return {status:"INVALID_INPUT"};
      const target = targets.resolve(member,args.target);
      if (!target) return {status:"TARGET_UNAVAILABLE"};
      if (name === "desktop_login") return login.issue(member,target);
      login.clear(member,target);
      return manager.close(member,target);
    }
  });
}
