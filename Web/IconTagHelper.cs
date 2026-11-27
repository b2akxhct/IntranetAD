using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.AspNetCore.Mvc.Routing;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using Microsoft.AspNetCore.Razor.TagHelpers;

namespace IntranetAD.Web;

/// <summary>
/// &lt;icon name="users" /&gt; → &lt;svg class="icon"&gt;&lt;use href="/img/icons.svg#i-users"/&gt;&lt;/svg&gt;
/// Sprite servi par l'application (compatible avec la CSP stricte).
/// </summary>
[HtmlTargetElement("icon", TagStructure = TagStructure.WithoutEndTag)]
public sealed class IconTagHelper(IUrlHelperFactory urlHelperFactory) : TagHelper
{
    [ViewContext, HtmlAttributeNotBound]
    public ViewContext ViewContext { get; set; } = null!;

    /// <summary>Nom de l'icône (sans le préfixe i-).</summary>
    public string Name { get; set; } = "";

    /// <summary>Taille réduite (15 px).</summary>
    public bool Small { get; set; }

    /// <summary>Classes CSS supplémentaires.</summary>
    public string? Class { get; set; }

    public override void Process(TagHelperContext context, TagHelperOutput output)
    {
        var sprite = urlHelperFactory.GetUrlHelper(ViewContext).Content("~/img/icons.svg");
        var href = HtmlEncoder.Default.Encode($"{sprite}#i-{Name}");

        output.TagName = "svg";
        output.TagMode = TagMode.StartTagAndEndTag;
        output.Attributes.SetAttribute("class", string.Join(' ', new[] { "icon", Small ? "sm" : null, Class }.Where(c => !string.IsNullOrEmpty(c))));
        output.Attributes.SetAttribute("aria-hidden", "true");
        output.Attributes.SetAttribute("focusable", "false");
        output.Content.SetHtmlContent($"<use href=\"{href}\"></use>");
    }
}
